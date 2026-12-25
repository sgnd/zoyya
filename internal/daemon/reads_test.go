//go:build linux || darwin

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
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
	page, err := f.log.List(context.Background(), store.ListOptions{Limit: store.MaxList})
	if err != nil {
		f.t.Fatal(err)
	}
	all := page.Rows
	slices.Reverse(all) // oldest first
	for _, r := range all {
		switch r.Command {
		case "connection list", "connection show", "audit list":
			rs = append(rs, r)
		}
	}
	return rs
}

// noSince is the args of a read row without its since, the time of the
// first folded read, which the tests of the counts do not pin.
func noSince(args json.RawMessage) string {
	var m map[string]string
	if err := json.Unmarshal(args, &m); err != nil {
		return string(args)
	}
	delete(m, "since")
	b, _ := json.Marshal(m)
	return string(b)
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
	// The two lists share a key: the grouping is counted for the account,
	// and its next row says so.
	want := []string{"connection list", "connection show", "audit list"}
	wantArgs := []string{`{"accounts":"all"}`, `{"accounts":"all"}`, `{"accounts":"all","folded":"1"}`}
	if len(rows) != len(want) {
		t.Fatalf("%d read rows; want %d: %+v", len(rows), len(want), rows)
	}
	for i, r := range rows {
		if r.Command != want[i] || r.Who != store.WhoAgent || r.AgentName != agentSaid || r.Account != "0" ||
			r.PID <= 0 || r.Outcome != store.OutcomeOK || noSince(r.Args) != wantArgs[i] || r.Ref != 0 ||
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

// A read that fails before it reads, or that agent-read refuses, read
// nothing: no row.
func TestAReadThatFailsWritesNoRow(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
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

// An agent that reads again and again gets one row every ten minutes for
// each command and scope; the next row of that key says how many were
// folded.
func TestAgentReadsFoldPerTenMinutes(t *testing.T) {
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
	clock.add(9*time.Minute + 59*time.Second)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	if rows := readRows(f); len(rows) != 1 {
		t.Fatalf("rows %+v; want still one row inside ten minutes", rows)
	}
	clock.add(time.Second)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != 2 || noSince(rows[1].Args) != `{"accounts":"all","folded":"5"}` {
		t.Fatalf("rows %+v; want a second row with the five folded reads", rows)
	}
	// A window with no read of that key in between: the count went with
	// the row above, and the next row has none.
	clock.add(readWindow)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	if rows := readRows(f); len(rows) != 3 || string(rows[2].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v", rows)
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

// A grouping is a read too.
func TestAGroupingIsARead(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(withArgs("connection list", true, `{"group":"program"}`)), "")
	if rows := readRows(f); len(rows) != 1 || string(rows[0].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v; want the grouping's row", rows)
	}
}

// connection show that names several programs, or none, still tells the
// caller something of the log: a read row, and LOG_FAILED in place of the
// answer when that row cannot be written.
func TestConnectionShowAnswersWithoutDataAreReads(t *testing.T) {
	for name, c := range map[string]struct {
		args string
		code out.Code
	}{
		"several programs": {`{"name":"curl"}`, out.ProgramInvalid},
		"no such program":  {`{"name":"nosuchprogram"}`, out.ConnectionNotFound},
		"no such row":      {`{"name":"999"}`, out.ConnectionNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			f := sampleLog(t, "")
			h := start(t, f.config(nil), nil)
			wantCode(t, h.mustCall(withArgs("connection show", true, c.args)), c.code)
			rows := readRows(f)
			if len(rows) != 1 || rows[0].Command != "connection show" || string(rows[0].Args) != `{"accounts":"all"}` {
				t.Fatalf("rows %+v; want one read row", rows)
			}
			// The same by a script writes nothing.
			wantCode(t, h.mustCall(withArgs("connection show", false, c.args)), c.code)
			if len(readRows(f)) != 1 {
				t.Fatalf("a script's read wrote a row")
			}
		})
	}
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	release := lockLog(t, f)
	resp := h.mustCall(withArgs("connection show", true, `{"name":"curl"}`))
	wantCode(t, resp, out.LogFailed)
	release()
	if len(readRows(f)) != 0 {
		t.Fatal("a row for a refused read")
	}
}

// lockLog holds the write lock of f's database until release: reads go on,
// and a row cannot be written.
func lockLog(t *testing.T, f *fx) (release func()) {
	t.Helper()
	ctx := context.Background()
	u := url.URL{Scheme: "file", Path: filepath.Join(f.paths.State, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_, _ = c.ExecContext(ctx, "ROLLBACK")
			_ = c.Close()
			_ = db.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// Two reads of one key at once while the log cannot be written: the second
// waits for the first one's row and shares its result, so neither is
// answered.
func TestAReadThatWaitsForAFailedRowIsRefused(t *testing.T) {
	f := sampleLog(t, "")
	clock := &fixedClock{t: t0}
	h := start(t, f.config(nil), func(s *Server) { s.clock = clock.now })
	release := lockLog(t, f)
	first := make(chan api.Response, 1)
	go func() {
		resp, err := h.call(listReq(api.ConnectionListArgs{}, true))
		if err != nil {
			resp.Error = &out.Error{Code: err.Error()}
		}
		first <- resp
	}()
	time.Sleep(300 * time.Millisecond) // the first is writing its row by now (busy timeout 2 s)
	second := h.mustCall(listReq(api.ConnectionListArgs{}, true))
	wantCode(t, <-first, out.LogFailed)
	wantCode(t, second, out.LogFailed)
	release()
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != 1 || string(rows[0].Args) != `{"accounts":"all"}` {
		t.Fatalf("rows %+v; want one row, and no count of the refused reads", rows)
	}
}

// One account has at most maxReadRowsPerAccount rows a window; its other
// reads are counted into its own next row, never another account's.
func TestReadRowsAreBoundedPerAccount(t *testing.T) {
	var r reads
	written := 0
	for i := range 5 {
		if n := r.note("1000", fmt.Sprintf("1000\x00cmd%d\x00own", i), t0); n.write != nil {
			written++
			r.written("1000", fmt.Sprintf("1000\x00cmd%d\x00own", i), n, nil)
		}
	}
	if written != maxReadRowsPerAccount || r.counts["1000"] != 2 {
		t.Fatalf("%d rows, %d counted; want %d and 2", written, r.counts["1000"], maxReadRowsPerAccount)
	}
	// Another account reads: its row carries none of 1000's.
	if n := r.note("1001", "1001\x00cmd0\x00own", t0); n.write == nil || n.folded != 0 || n.other != 0 {
		t.Fatalf("1001's row %+v", n)
	}
	// 1000's next row, in the next window, carries its own two.
	if n := r.note("1000", "1000\x00cmd0\x00own", t0.Add(readWindow)); n.write == nil || n.folded != 2 {
		t.Fatalf("1000's next row %+v; want its 2 reads", n)
	}
}

// At most maxReadAccounts accounts have rows in one window, root always
// among them; an account past that is counted for itself and gets its row
// with its count in a later window.
func TestReadAccountsAreBoundedAndRootAlwaysHasItsRow(t *testing.T) {
	var r reads
	written := map[string]bool{}
	for i := range 30 {
		a := strconv.Itoa(1000 + i)
		if n := r.note(a, a+"\x00audit list\x00own", t0); n.write != nil {
			written[a] = true
			r.written(a, a+"\x00audit list\x00own", n, nil)
		}
	}
	if len(written) != maxReadAccounts-1 {
		t.Fatalf("%d accounts with rows; want %d", len(written), maxReadAccounts-1)
	}
	if n := r.note(rootAccount, "0\x00audit list\x00all", t0); n.write == nil {
		t.Fatal("root got no row")
	}
	late := strconv.Itoa(1000 + 29)
	if written[late] || r.counts[late] != 1 {
		t.Fatalf("account %s: row %v, counted %d", late, written[late], r.counts[late])
	}
	if n := r.note(late, late+"\x00audit list\x00own", t0.Add(readWindow)); n.write == nil || n.folded != 1 {
		t.Fatalf("account %s's next row %+v; want its own count", late, n)
	}
}

// However many accounts read, the counts held stay bounded; the counts past
// the bound wait unattributed for root's next row, and no read is lost.
func TestReadCountsStayBoundedAndOnlyRootSeesTheUnattributed(t *testing.T) {
	var r reads
	total, inRows := 0, 0
	for w := range 10 {
		now := t0.Add(time.Duration(w) * readWindow)
		for i := range 500 {
			a := strconv.Itoa(1000 + w*500 + i)
			key := a + "\x00connection list\x00own"
			for range 2 {
				total++
				n := r.note(a, key, now)
				if n.write != nil {
					if n.other != 0 {
						t.Fatalf("account %s's row carries %d unattributed reads", a, n.other)
					}
					inRows += 1 + n.folded
					r.written(a, key, n, nil)
				}
			}
		}
		if len(r.counts) > maxWaitingAccounts || len(r.keys) > maxReadAccounts*maxReadRowsPerAccount {
			t.Fatalf("window %d: %d counts, %d keys held", w, len(r.counts), len(r.keys))
		}
	}
	n := r.note(rootAccount, "0\x00audit list\x00all", t0.Add(time.Hour))
	if n.write == nil || n.other == 0 {
		t.Fatalf("root's row %+v; want the unattributed reads", n)
	}
	inRows += 1 + n.folded + n.other
	total++
	waiting := 0
	for _, c := range r.counts {
		waiting += c
	}
	if inRows+waiting+r.other != total {
		t.Fatalf("%d in rows, %d waiting, %d other, of %d reads", inRows, waiting, r.other, total)
	}
}

// A clean stop writes the counts that wait for a row, one row per account.
func TestACleanStopWritesTheWaitingCounts(t *testing.T) {
	f := sampleLog(t, "")
	clock := &fixedClock{t: t0}
	h := start(t, f.config(nil), func(s *Server) { s.clock = clock.now })
	for range 4 {
		wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	}
	h.stop()
	var stop []store.Row
	for _, r := range f.rows() {
		if r.Command == CommandAgentReads {
			stop = append(stop, r)
		}
	}
	if len(stop) != 1 || stop[0].Who != store.WhoDaemon || stop[0].Account != "0" || string(stop[0].Args) != `{"folded":"3"}` {
		t.Fatalf("rows of the stop %+v; want the 3 counted reads of account 0", stop)
	}
}

// A read that waited for its key's row, which was then written, is counted
// into the account's next row; the counts a row that failed carried wait
// for the next row.
func TestCountsSurviveAWaitAndAFailedRow(t *testing.T) {
	f := sampleLog(t, "")
	clock := &fixedClock{t: t0}
	h := start(t, f.config(nil), func(s *Server) { s.clock = clock.now })
	call := func() <-chan api.Response {
		ch := make(chan api.Response, 1)
		go func() {
			resp, err := h.call(listReq(api.ConnectionListArgs{}, true))
			if err != nil {
				resp.Error = &out.Error{Code: err.Error()}
			}
			ch <- resp
		}()
		return ch
	}
	// The log is slow: the first read waits on it, the second on the
	// first one's row; the row is written in the end, and both answer.
	release := lockLog(t, f)
	first := call()
	time.Sleep(300 * time.Millisecond)
	second := call()
	time.Sleep(300 * time.Millisecond)
	release()
	wantCode(t, <-first, "")
	wantCode(t, <-second, "")
	// The next window's row fails: its count of 1 waits; the row after
	// carries it.
	clock.add(readWindow)
	release = lockLog(t, f)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), out.LogFailed)
	release()
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != 2 || string(rows[0].Args) != `{"accounts":"all"}` || noSince(rows[1].Args) != `{"accounts":"all","folded":"1"}` {
		t.Fatalf("rows %+v; want the waited read counted into the second row", rows)
	}
}

// fillFull fills the log over its limit of 1000 rows: one change row, then
// flood read rows of account flooder, and prunes, so the audit is full.
func fillFull(t *testing.T, f *fx, flooder string) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.log.Audit(ctx, store.Entry{Who: store.WhoPerson, Account: "0", Command: "config set",
		Outcome: store.OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	for range 1100 {
		if _, err := f.log.Audit(ctx, store.Entry{Who: store.WhoAgent, Account: flooder, Command: "connection list",
			Args: []store.Arg{{Name: "accounts", Value: "own"}}, Outcome: store.OutcomeOK}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.log.Prune(ctx); err != nil || !f.log.AuditFull() || !f.log.ReadHeavy(flooder) {
		t.Fatalf("Prune: %v, full %v; want the audit full and %s over its share", err, f.log.AuditFull(), flooder)
	}
}

// A flood of reads by one account never takes the rows of another: while
// the audit is full, an agent of another account still gets its read row.
func TestAFloodOfOneAccountKeepsAnotherAccountsReadRows(t *testing.T) {
	f := newFx(t, fxOpts{maxAuditRows: 1000})
	fillFull(t, f, "1000")
	h := start(t, f.config(nil), nil)
	before := len(readRows(f))
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	if len(rows) != before+1 || rows[len(rows)-1].Account != "0" {
		t.Fatalf("%d read rows after the read, last %+v; want a row of account 0", len(rows), rows[len(rows)-1])
	}
}

// An account over its share while the audit is full gets one read row a
// day for each command and scope; the next one carries the reads between,
// and when the first of them was.
func TestAnAccountOverItsShareGetsOneSummaryRowADay(t *testing.T) {
	f := newFx(t, fxOpts{maxAuditRows: 1000})
	fillFull(t, f, "0")
	clock := &fixedClock{t: t0}
	h := start(t, f.config(nil), func(s *Server) { s.clock = clock.now })
	before := len(readRows(f))
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	clock.add(time.Hour)
	for range 3 {
		wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	}
	if n := len(readRows(f)); n != before+1 {
		t.Fatalf("%d read rows; want one new row inside the day", n-before)
	}
	clock.add(23 * time.Hour)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), "")
	rows := readRows(f)
	want := `{"accounts":"all","folded":"3","since":"` + t0.Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	if len(rows) != before+2 || string(rows[len(rows)-1].Args) != want {
		t.Fatalf("last row %s; want %s", rows[len(rows)-1].Args, want)
	}
}
