//go:build linux || darwin

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

func openLog(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	st, err := store.Open(context.Background(), store.Options{Dir: dir, Owner: me()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for _, account := range []string{strconv.FormatUint(uint64(me()), 10), "4242"} {
		if _, err := st.Audit(context.Background(), store.Entry{Who: store.WhoAgent, Account: account,
			Command: "rule create", Outcome: "ADMIN_REQUIRED"}); err != nil {
			t.Fatal(err)
		}
	}
	return st, dir
}

// auditRows writes one final row for each account, in order, at one
// minute apart from t0, and returns the log.
func auditRows(t *testing.T, accounts ...string) *store.Store {
	t.Helper()
	at := t0
	st, err := store.Open(context.Background(), store.Options{Dir: filepath.Join(t.TempDir(), "state"), Owner: me(),
		Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for i, account := range accounts {
		at = t0.Add(time.Duration(i) * time.Minute)
		who := store.WhoAgent
		if i%2 == 1 {
			who = store.WhoPerson
		}
		if _, err := st.Audit(context.Background(), store.Entry{Who: who, Account: account, Command: "config set",
			Args: []store.Arg{{Name: "key", Value: "mode"}}, Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func auditReq(args api.AuditListArgs, agent bool) api.Request {
	b, _ := json.Marshal(args)
	return withArgs("audit list", agent, string(b))
}

func auditOf(t *testing.T, h *harness, args api.AuditListArgs) api.AuditListData {
	t.Helper()
	resp := h.mustCall(auditReq(args, false))
	checkSnakeKeys(t, resp.Data)
	return decodeData[api.AuditListData](t, resp)
}

func seqs(rows []api.AuditRow) []int64 {
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.Seq)
	}
	return out
}

// Root reads every account's rows, the newest first; another account reads
// its own, and one with no rows an empty list.
func TestAuditListIsTheCallersOwnUnlessRoot(t *testing.T) {
	st := auditRows(t, "0", "1000", "1001", "1000")
	as := func(uid uint32) Config { return Config{Ancestors: noAgent, PeerOf: asUID(uid), Audit: st} }
	d := auditOf(t, start(t, as(0), nil), api.AuditListArgs{})
	if got := seqs(d.Entries); !slices.Equal(got, []int64{4, 3, 2, 1}) || d.Accounts != api.AccountsAll || d.More {
		t.Fatalf("root: %v accounts=%s more=%v", got, d.Accounts, d.More)
	}
	d = auditOf(t, start(t, as(1000), nil), api.AuditListArgs{})
	if got := seqs(d.Entries); !slices.Equal(got, []int64{4, 2}) || d.Accounts != api.AccountsOwn {
		t.Fatalf("1000: %v accounts=%s", got, d.Accounts)
	}
	d = auditOf(t, start(t, as(4242), nil), api.AuditListArgs{})
	if d.Entries == nil || len(d.Entries) != 0 || d.Accounts != api.AccountsOwn {
		t.Fatalf("an account with no rows: %+v", d)
	}
}

// Every field of a row reaches the answer.
func TestAuditListRowsCarryEveryField(t *testing.T) {
	st := auditRows(t, "0")
	d := auditOf(t, start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: st}, nil), api.AuditListArgs{})
	r := d.Entries[0]
	if r.Seq != 1 || r.At != "2026-12-01T09:00:00Z" || r.Who != "agent" || r.Account != "0" || r.Command != "config set" ||
		string(r.Args) != `{"key":"mode"}` || r.Outcome != "ok" || r.Prev != strings.Repeat("0", 64) || len(r.Hash) != 64 {
		t.Fatalf("row %+v", r)
	}
}

// agent-read off stops an agent, and a caller that may be one, from reading
// the audit, root too; show-other-users widens the connections only.
func TestAuditListFollowsAgentRead(t *testing.T) {
	withRows := func(settings string) *fx {
		f := newFx(t, fxOpts{settings: settings})
		for _, account := range []string{"0", "1000", "1001"} {
			if _, err := f.log.Audit(context.Background(), store.Entry{Who: store.WhoAgent, Account: account,
				Command: "config set", Outcome: "ADMIN_REQUIRED"}); err != nil {
				t.Fatal(err)
			}
		}
		return f
	}
	f := withRows("agent-read = \"off\"\nshow-other-users = \"on\"\n")
	user := func(c *Config) { c.PeerOf = asUID(1000) }
	h := start(t, f.config(user), nil)
	resp := h.mustCall(auditReq(api.AuditListArgs{}, true))
	wantCode(t, resp, out.ServiceDenied)
	if !strings.Contains(resp.Error.Message, "record of changes") {
		t.Fatalf("message %q", resp.Error.Message)
	}
	wantCode(t, start(t, f.config(nil), nil).mustCall(auditReq(api.AuditListArgs{}, true)), out.ServiceDenied)
	// No look at the caller's processes: unknown, which may be an agent.
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000); c.Ancestors = nil }), nil)
	wantCode(t, h.mustCall(auditReq(api.AuditListArgs{}, false)), out.ServiceDenied)
	// A script of another account reads its own rows, show-other-users or not.
	d := auditOf(t, start(t, f.config(user), nil), api.AuditListArgs{})
	if d.Accounts != api.AccountsOwn || !slices.Equal(seqs(d.Entries), []int64{2}) {
		t.Fatalf("a script with show-other-users: %s %v", d.Accounts, seqs(d.Entries))
	}
	// audit check shows no row: it answers like doctor, agent-read or not.
	wantCode(t, h.mustCall(request("audit check", true)), "")

	f = withRows("")
	h = start(t, f.config(user), nil)
	d = decodeData[api.AuditListData](t, h.mustCall(auditReq(api.AuditListArgs{}, true)))
	if d.Accounts != api.AccountsOwn || !slices.Equal(seqs(d.Entries), []int64{2}) {
		t.Fatalf("an agent: %s %v", d.Accounts, seqs(d.Entries))
	}
	d = decodeData[api.AuditListData](t, start(t, f.config(nil), nil).mustCall(auditReq(api.AuditListArgs{}, true)))
	// The three rows, and the row of the agent's read before.
	if d.Accounts != api.AccountsAll || len(d.Entries) != 4 || d.Entries[0].Command != "audit list" || d.Entries[0].Account != "1000" {
		t.Fatalf("a root agent: %s %v", d.Accounts, seqs(d.Entries))
	}
}

func TestAuditListFilters(t *testing.T) {
	st := auditRows(t, "0", "0", "0", "0", "0")
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: st}, nil)
	for _, tt := range []struct {
		name string
		args api.AuditListArgs
		want []int64
	}{
		{"who agent", api.AuditListArgs{Who: "agent"}, []int64{5, 3, 1}},
		{"who person", api.AuditListArgs{Who: "person"}, []int64{4, 2}},
		{"who file", api.AuditListArgs{Who: "file"}, []int64{}},
		{"since", api.AuditListArgs{Since: "2026-12-01T09:03:00Z"}, []int64{5, 4}},
		{"since in another zone", api.AuditListArgs{Since: "2026-12-01T16:03:00+07:00"}, []int64{5, 4}},
		{"until", api.AuditListArgs{Until: "2026-12-01T09:01:00Z"}, []int64{1}},
		{"since and until", api.AuditListArgs{Since: "2026-12-01T09:01:00Z", Until: "2026-12-01T09:03:00Z"}, []int64{3, 2}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := seqs(auditOf(t, h, tt.args).Entries); !slices.Equal(got, tt.want) {
				t.Fatalf("%v, want %v", got, tt.want)
			}
		})
	}
}

// Pages go on below the last row of the page before.
func TestAuditListPages(t *testing.T) {
	st := auditRows(t, "0", "0", "0", "0", "0")
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: st}, nil)
	var got [][]int64
	args := api.AuditListArgs{Limit: 2}
	for {
		d := auditOf(t, h, args)
		got = append(got, seqs(d.Entries))
		if !d.More {
			break
		}
		args.Before = d.Entries[len(d.Entries)-1].Seq
	}
	if fmt.Sprint(got) != "[[5 4] [3 2] [1]]" {
		t.Fatalf("pages %v", got)
	}
}

func TestAuditListRefusesBadArguments(t *testing.T) {
	st := auditRows(t, "0")
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: st}, nil)
	for name, args := range map[string]string{
		"an author that is not one":  `{"who":"root"}`,
		"a time of the command line": `{"since":"yesterday"}`,
		"until before since":         `{"since":"2026-12-02T00:00:00Z","until":"2026-12-01T00:00:00Z"}`,
		"a limit over a page":        `{"limit":10001}`,
		"a negative limit":           `{"limit":-1}`,
		"a negative row":             `{"before":-1}`,
		"an unknown argument":        `{"account":"1000"}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, h.mustCall(withArgs("audit list", false, args)), out.CodeUsage)
		})
	}
}

// audit check of a whole chain says how many rows it walked and where the
// chain starts and ends; an empty audit is a whole chain of no rows.
func TestAuditCheckSaysWhatItWalked(t *testing.T) {
	for n, accounts := range [][]string{{}, {"0", "1000", "0"}} {
		st := auditRows(t, accounts...)
		h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(1000), Audit: st}, nil)
		resp := h.mustCall(request("audit check", false))
		checkSnakeKeys(t, resp.Data)
		d := decodeData[api.AuditCheckData](t, resp)
		zero := strings.Repeat("0", 64)
		if d.Rows != int64(len(accounts)) || d.From != (api.AuditHead{Hash: zero}) || d.Head.Seq != int64(len(accounts)) ||
			(n == 0 && d.Head.Hash != zero) || (n == 1 && (d.Head.Hash == zero || len(d.Head.Hash) != 64)) {
			t.Fatalf("check of %d rows: %+v", len(accounts), d)
		}
	}
}

func TestAuditCheckNamesTheFirstBadRow(t *testing.T) {
	st, dir := openLog(t)
	h := start(t, Config{Ancestors: noAgent, Audit: st}, nil)
	if resp := h.mustCall(request("audit check", true)); !resp.OK {
		t.Fatalf("%+v", resp.Error)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DELETE FROM audit WHERE seq = 1"); err != nil {
		t.Fatal(err)
	}
	resp := h.mustCall(request("audit check", true))
	wantCode(t, resp, out.AuditInvalid)
	if resp.Error.Message != "the record of changes does not check from row 1: the next row is 2" {
		t.Fatalf("message %q", resp.Error.Message)
	}
}

// A row the list cannot read, because a value in it was edited, is named as
// audit check names it.
func TestAuditListNamesARowItCannotRead(t *testing.T) {
	st, dir := openLog(t)
	h := start(t, Config{Ancestors: noAgent, Audit: st}, nil)
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{"DROP TRIGGER audit_rows_stay", "UPDATE audit SET pid = 1099511627776 WHERE seq = 1"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	resp := h.mustCall(request("audit list", true))
	wantCode(t, resp, out.AuditInvalid)
	if resp.Error.Message != "the record of changes does not check from row 1: a field holds a value of the wrong kind" {
		t.Fatalf("message %q", resp.Error.Message)
	}
}

// A log that did not open at start is not hidden: the audit commands answer
// why, and `status` names it.
func TestAuditAnswersWhyTheLogDidNotOpen(t *testing.T) {
	for name, c := range map[string]struct {
		problem error
		code    out.Code
		state   string
	}{
		"cut tail":    {&store.ChainError{Seq: 4, Why: "the head in meta is row 5, the last row is 3"}, out.AuditInvalid, "invalid"},
		"other fault": {errors.New("disk error"), out.LogFailed, "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, Config{Ancestors: noAgent, LogProblem: c.problem}, nil)
			wantCode(t, h.mustCall(request("audit check", false)), c.code)
			wantCode(t, h.mustCall(request("audit list", false)), c.code)
			st := statusOf(t, h.mustCall(request("status", false)))
			if st.Log == nil || st.Log.State != c.state || st.Log.Problem != c.problem.Error() {
				t.Fatalf("status log %+v; want state %s and the problem", st.Log, c.state)
			}
		})
	}
}

func TestStatusSaysTheLogIsOpen(t *testing.T) {
	st, _ := openLog(t)
	h := start(t, Config{Ancestors: noAgent, Audit: st}, nil)
	if s := statusOf(t, h.mustCall(request("status", false))); s.Log == nil || s.Log.State != "open" {
		t.Fatalf("status log %+v; want open", s.Log)
	}
}

// A daemon built without a log at all (no log meant) does not serve them.
func TestAuditIsNotServedWithoutALog(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	wantCode(t, h.mustCall(request("audit list", false)), out.NotBuilt)
	wantCode(t, h.mustCall(request("audit check", false)), out.NotBuilt)
}

// zoyyad cuts a page at pageBytes of JSON, which can be past the store's
// bound by text: a backslash the store keeps as one byte is two in JSON.
// The cut page says more, and the next page goes on below it.
func TestAuditListCutsAPageAtItsJSONSize(t *testing.T) {
	st, dir := openLog(t)
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// 600 rows with a program of 4,000 backslashes each, written past the
	// store: List reads them without walking the chain. The store's
	// bound by text keeps every row on one page; their JSON is over 4 MiB.
	const n = 600
	if _, err := db.Exec(`WITH RECURSIVE i(k) AS (SELECT 3 UNION ALL SELECT k + 1 FROM i WHERE k < ?)
		INSERT INTO audit (seq, at, who, account, pid, program, agent_name, command, args, dry_run, outcome,
			state_before, state_after, prev, hash)
		SELECT k, '2026-12-01T09:00:00Z', 'agent', '0', 1, replace(printf('%4000s', ''), ' ', '\'), '',
			'rule create', '{}', 0, 'NEEDS_PERSON', '', '', '', '' FROM i`, n+2); err != nil {
		t.Fatal(err)
	}
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: st}, nil)
	resp := h.mustCall(auditReq(api.AuditListArgs{Limit: store.MaxList}, false))
	d := decodeData[api.AuditListData](t, resp)
	b, _ := json.Marshal(d.Entries)
	if !d.More || len(d.Entries) >= n+2 || len(b) > pageBytes+16<<10 || d.Entries[0].Seq != n+2 {
		t.Fatalf("%d rows, %d bytes, more %v; want a page cut near %d bytes that says more", len(d.Entries), len(b), d.More, pageBytes)
	}
	next := decodeData[api.AuditListData](t, h.mustCall(auditReq(api.AuditListArgs{Limit: store.MaxList,
		Before: d.Entries[len(d.Entries)-1].Seq}, false)))
	if len(d.Entries)+len(next.Entries) != n+2 || next.Entries[0].Seq != d.Entries[len(d.Entries)-1].Seq-1 {
		t.Fatalf("pages of %d and %d rows; want %d in all, the second below the first", len(d.Entries), len(next.Entries), n+2)
	}
}
