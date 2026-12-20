//go:build linux || darwin

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"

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

// A caller that is not root sees only its own account's rows.
func TestAuditListShowsTheCallersOwnRows(t *testing.T) {
	if me() == 0 {
		t.Skip("runs as root: every row is the caller's to see")
	}
	st, _ := openLog(t)
	h := start(t, Config{Ancestors: noAgent, Audit: st}, nil)
	resp := h.mustCall(request("audit list", true))
	if !resp.OK {
		t.Fatalf("%+v", resp.Error)
	}
	b, _ := json.Marshal(resp.Data)
	var data AuditListData
	if err := json.Unmarshal(b, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Entries) != 1 || data.Entries[0].Account != strconv.FormatUint(uint64(me()), 10) {
		t.Fatalf("entries %+v; want only the caller's row", data.Entries)
	}
}

func TestAuditListRefusesFiltersItCannotApply(t *testing.T) {
	st, _ := openLog(t)
	h := start(t, Config{Ancestors: noAgent, Audit: st}, nil)
	req := request("audit list", false)
	req.Args = json.RawMessage(`{"who":"agent"}`)
	wantCode(t, h.mustCall(req), out.NotBuilt)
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
