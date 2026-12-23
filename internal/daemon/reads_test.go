//go:build linux || darwin

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// readRows are the rows of the reads in f's log, the oldest first.
func readRows(f *fx) []store.Row {
	var rs []store.Row
	for _, r := range f.rows() {
		switch r.Command {
		case "connection list", "connection show", "audit list":
			rs = append(rs, r)
		}
	}
	return rs
}

// fixedClock is a clock a test moves.
type fixedClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fixedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fixedClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// Each read of the log's rows by an AI agent is a row: who, the account,
// the process, the command and whose rows, and nothing of what it read.
func TestAnAgentReadIsOneAuditRow(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{Find: "secret-host", Focus: "curl"}, true)), "")
	wantCode(t, h.mustCall(withArgs("connection show", true, `{"name":"/usr/bin/curl"}`)), "")
	wantCode(t, h.mustCall(withArgs("connection list", true, `{"group":"domain"}`)), "")
	wantCode(t, h.mustCall(auditReq(api.AuditListArgs{Who: "agent"}, true)), "")
	rows := readRows(f)
	// The two lists share a key: the grouping is folded into the first.
	want := []string{"connection list", "connection show", "audit list"}
	if len(rows) != len(want) {
		t.Fatalf("%d read rows; want %d: %+v", len(rows), len(want), rows)
	}
	for i, r := range rows {
		if r.Command != want[i] || r.Who != store.WhoAgent || r.AgentName != agentSaid || r.Account != "0" ||
			r.PID <= 0 || r.Outcome != store.OutcomeOK || string(r.Args) != `{"accounts":"all"}` || r.Ref != 0 ||
			r.Program != "" || r.StateBefore != "" || r.StateAfter != "" {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	wantCode(t, h.mustCall(request("audit check", false)), "")
}

// A read by a caller that is not an agent writes nothing; a caller whose
// look did not finish may be one, and its read is a row.
func TestOnlyACallerThatMayBeAnAgentIsRecorded(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), "")
	wantCode(t, h.mustCall(showReq("1")), "")
	wantCode(t, h.mustCall(auditReq(api.AuditListArgs{}, false)), "")
	if rows := readRows(f); len(rows) != 0 {
		t.Fatalf("a script's reads wrote %+v", rows)
	}
	h = start(t, f.config(func(c *Config) { c.Ancestors = nil; c.PeerOf = asUID(1000) }), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), "")
	rows := readRows(f)
	if len(rows) != 1 || rows[0].Who != store.WhoAgent || rows[0].AgentName != "unknown" || rows[0].Account != "1000" ||
		string(rows[0].Args) != `{"accounts":"own"}` {
		t.Fatalf("rows %+v; want the read of an unknown caller", rows)
	}
}

// A read that fails, or that agent-read refuses, read nothing: no row.
func TestAReadThatFailsWritesNoRow(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(withArgs("connection show", true, `{"name":"999"}`)), out.ConnectionNotFound)
	wantCode(t, h.mustCall(withArgs("connection list", true, `{"limit":-1}`)), out.CodeUsage)
	wantCode(t, h.mustCall(withArgs("audit list", true, `{"who":"root"}`)), out.CodeUsage)
	wantCode(t, h.mustCall(withArgs("connection list", true, `{"group":"country"}`)), out.NotBuilt)
	f2 := sampleLog(t, "agent-read = \"off\"\n")
	h2 := start(t, f2.config(nil), nil)
	wantCode(t, h2.mustCall(listReq(api.ConnectionListArgs{}, true)), out.ServiceDenied)
	if rows := append(readRows(f), readRows(f2)...); len(rows) != 0 {
		t.Fatalf("failed reads wrote %+v", rows)
	}
}

// An agent that reads again and again gets one row a minute for each
// command and scope; the next row of that key says how many were folded.
func TestAgentReadsFoldPerMinute(t *testing.T) {
	f := sampleLog(t, "")
	clock := &fixedClock{t: t0}
	h := start(t, f.config(nil), func(s *Server) { s.clock = clock.now })
	for range 5 {
		wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	}
	wantCode(t, h.mustCall(showReq("1")), "") // a script: no row, no count
	if rows := readRows(f); len(rows) != 1 || string(rows[0].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v; want one row for five reads", rows)
	}
	clock.add(30 * time.Second)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	clock.add(31 * time.Second)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != 2 || string(rows[1].Args) != `{"accounts":"all","folded":"5"}` {
		t.Fatalf("rows %+v; want a second row with the five folded reads", rows)
	}
	// A window with no read of that key in between: the count went with
	// the row above, and the next row has none.
	clock.add(5 * time.Minute)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	if rows := readRows(f); len(rows) != 3 || string(rows[2].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v", rows)
	}
}

// Many keys in one window: at most maxReadRows rows, and the reads past
// them go into the next row written; no count is lost.
func TestReadRowsAreBoundedOverEveryKey(t *testing.T) {
	var r reads
	now := t0
	written, counted := 0, 0
	for i := range 100 {
		row, write := r.note(fmt.Sprintf("%d\x00connection list\x00own", 1000+i), now)
		if write {
			written++
			counted += row.folded + row.other
		}
	}
	if written != maxReadRows {
		t.Fatalf("%d rows in one window; want %d", written, maxReadRows)
	}
	row, write := r.note("1000\x00connection list\x00own", now.Add(readWindow))
	if !write || row.other != 100-maxReadRows || row.folded != 0 {
		t.Fatalf("the next window's first row %+v, %v; want other %d", row, write, 100-maxReadRows)
	}
	if counted+written+row.other != 100 {
		t.Fatalf("%d reads accounted for; want 100", counted+written+row.other)
	}
}

// The table holds the keys of this window and of the last only, however
// many keys come and go.
func TestReadKeysStayFew(t *testing.T) {
	var r reads
	total, accounted := 0, 0
	for w := range 200 {
		now := t0.Add(time.Duration(w) * readWindow)
		for i := range 50 {
			key := fmt.Sprintf("%d\x00audit list\x00own", w*50+i)
			for range 3 { // the second and third are folded
				total++
				row, write := r.note(key, now)
				if write {
					accounted += 1 + row.folded + row.other
				}
			}
		}
		if n := len(r.keys) + len(r.carry); n > 2*maxReadRows {
			t.Fatalf("window %d: %d keys held", w, n)
		}
	}
	// What is not yet in a row waits in the table for the next one.
	waiting := r.other
	for _, n := range r.keys {
		waiting += n
	}
	for _, n := range r.carry {
		waiting += n
	}
	if accounted+waiting != total {
		t.Fatalf("%d written and %d waiting of %d reads", accounted, waiting, total)
	}
}

// A read whose row cannot be written is refused and sends no data; the next
// read that gets its row carries what was counted meanwhile.
func TestAReadThatCannotBeRecordedIsRefused(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	ctx := context.Background()
	u := url.URL{Scheme: "file", Path: filepath.Join(f.paths.State, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	resp := h.mustCall(listReq(api.ConnectionListArgs{}, true))
	wantCode(t, resp, out.LogFailed)
	// A person still reads: nothing is recorded for it.
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), "")
	if _, err := c.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != 1 || string(rows[0].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v; want one row, for the read that was answered", rows)
	}
	wantCode(t, h.mustCall(request("audit check", false)), "")
}

// Reads at once by one agent: one row, the rest counted, and the chain
// stays whole.
func TestConcurrentAgentReadsShareOneRow(t *testing.T) {
	f := sampleLog(t, "")
	clock := &fixedClock{t: t0}
	const n = 16
	h := start(t, f.config(func(c *Config) { c.Limits = Limits{MaxConnsPerAccount: n} }), func(s *Server) { s.clock = clock.now })
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := h.call(listReq(api.ConnectionListArgs{}, true))
			if err == nil && !resp.OK {
				err = fmt.Errorf("%+v", resp.Error)
			}
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	clock.add(readWindow)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	var args map[string]string
	if len(rows) != 2 || json.Unmarshal(rows[1].Args, &args) != nil || args["folded"] != fmt.Sprint(n-1) {
		t.Fatalf("rows %+v; want one row and then the %d folded", rows, n-1)
	}
	wantCode(t, h.mustCall(request("audit check", false)), "")
}

// The counts of a grouping are a read too, and a row says how many reads of
// other keys got no row of their own.
func TestAGroupingIsAReadAndOtherReadsAreCarried(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), func(s *Server) { s.reads.other = 3 })
	wantCode(t, h.mustCall(withArgs("connection list", true, `{"group":"program"}`)), "")
	rows := readRows(f)
	if len(rows) != 1 || string(rows[0].Args) != `{"accounts":"all","other-reads":"3"}` {
		t.Fatalf("rows %+v; want the grouping's row with the 3 other reads", rows)
	}
}
