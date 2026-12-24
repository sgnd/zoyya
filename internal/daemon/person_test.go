//go:build linux || darwin

package daemon

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/store"
)

// isPersonRow says r is the row of an answer of the person tier.
func isPersonRow(r store.Row) bool { return strings.Contains(string(r.Args), `"person-check"`) }

// changeRows are the rows of changes: rows minus those of the person check.
func changeRows(rows []store.Row) []store.Row {
	var ch []store.Row
	for _, r := range rows {
		if !isPersonRow(r) {
			ch = append(ch, r)
		}
	}
	return ch
}

// wantRefusals checks that rows are n refusals of the person tier, each
// NEEDS_PERSON, by who when who is set, and nothing else.
func wantRefusals(t *testing.T, rows []store.Row, n int, who store.Who) {
	t.Helper()
	if len(rows) != n {
		t.Fatalf("%d rows; want %d refusals: %+v", len(rows), n, rows)
	}
	for _, r := range rows {
		if !isPersonRow(r) || r.Outcome != string(out.NeedsPerson) || (who != "" && r.Who != who) {
			t.Fatalf("row %+v; want a refusal of the person tier by %q", r, who)
		}
	}
}

func TestRequestDigestIsOfTheCommandAndCanonicalArguments(t *testing.T) {
	d := func(command, args string) string {
		return requestDigest(api.Request{Command: command, Args: json.RawMessage(args)})
	}
	same := [][2]string{
		{`{"key":"mode","value":"ask"}`, `{ "value" : "ask", "key":"mode" }`},
		{``, `{}`},
		{`{"n":1.50}`, `{"n":1.50}`},
	}
	for _, c := range same {
		if d("config set", c[0]) != d("config set", c[1]) {
			t.Errorf("%s and %s give two digests", c[0], c[1])
		}
	}
	differ := [][2]string{
		{`{"key":"mode","value":"ask"}`, `{"key":"mode","value":"silent-allow"}`},
		{`{"n":1.5}`, `{"n":1.50}`}, // numbers as written
		{`{"keep_data":true}`, `{"keep_data":false}`},
	}
	for _, c := range differ {
		if d("config set", c[0]) == d("config set", c[1]) {
			t.Errorf("%s and %s give one digest", c[0], c[1])
		}
	}
	if d("service stop", `{}`) == d("service uninstall", `{}`) {
		t.Error("two commands give one digest")
	}
	if got := d("service stop", ""); len(got) != 64 {
		t.Errorf("digest %q", got)
	}
}

func TestApprovalIsTakenOnceForItsDigestWithinItsLife(t *testing.T) {
	var a approvals
	now := time.Now()
	if !a.begin("id1", now) || a.begin("id1", now) {
		t.Fatal("an id reached the check twice")
	}
	a.grant("id1", "d1", now)
	if a.take("id1", "d2", now) {
		t.Fatal("a yes for one change was taken for another")
	}
	if a.take("id1", "d1", now) {
		t.Fatal("a yes was taken after a failed take: it must be gone")
	}
	a.grant("id1", "d1", now)
	if !a.take("id1", "d1", now.Add(59*time.Second)) {
		t.Fatal("a yes within its 60 seconds was refused")
	}
	if a.take("id1", "d1", now) {
		t.Fatal("a yes was taken twice")
	}
	a.grant("id2", "d1", now)
	if a.take("id2", "d1", now.Add(approvalLife)) {
		t.Fatal("a yes older than 60 seconds was taken")
	}
	if a.take("never", "d1", now) {
		t.Fatal("a yes that was never given was taken")
	}
	// An id stays seen for seenLife, then may come again.
	if a.begin("id1", now.Add(seenLife-time.Second)) || !a.begin("id1", now.Add(seenLife+time.Second)) {
		t.Fatal("seen ids are not kept for seenLife, or never age out")
	}
}

func TestApprovalsRefuseNewIDsWhenFull(t *testing.T) {
	var a approvals
	now := time.Now()
	for i := range maxSeen {
		if !a.begin(api.NewID(), now) {
			t.Fatalf("id %d refused", i)
		}
	}
	if a.begin(api.NewID(), now) {
		t.Fatal("an id was taken past the bound, which would forget an old one")
	}
	if !a.begin(api.NewID(), now.Add(seenLife+time.Second)) {
		t.Fatal("old ids did not age out")
	}
}

// A request id that reached the person check once does not reach it again:
// a second request with that id, here for another loosening, is refused
// without asking, and written.
func TestARequestIDReachesThePersonCheckOnce(t *testing.T) {
	yes := &fakePerson{yes: true}
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	req := setReq("show-other-users", "on", false)
	wantCode(t, h.mustCall(req), "")
	again := setReq("retention", "7d", false)
	again.ID = req.ID
	wantCode(t, h.mustCall(again), out.NeedsPerson)
	if len(yes.calls) != 1 {
		t.Fatalf("the person check ran %d times for one request id", len(yes.calls))
	}
	rows := f.rows()
	last := rows[len(rows)-1]
	if !isPersonRow(last) || last.Outcome != string(out.NeedsPerson) || !strings.Contains(string(last.Args), "used before") {
		t.Fatalf("last row %+v; want the refusal of the second use", last)
	}
}

// The check is asked with the caller's process and account from the
// kernel, the request's id and digest, and when the connection came.
func TestThePersonCheckGetsTheCallerAndTheBinding(t *testing.T) {
	yes := &fakePerson{yes: true}
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	before := time.Now()
	req := setReq("show-other-users", "on", false)
	wantCode(t, h.mustCall(req), "")
	c := yes.calls[0]
	if c.ID != req.ID || c.Digest != requestDigest(req) || c.Command != "config set" || c.PID <= 0 || c.UID != 0 {
		t.Fatalf("challenge %+v", c)
	}
	if c.Accepted.Before(before.Add(-time.Second)) || c.Accepted.After(time.Now()) {
		t.Fatalf("accepted at %v", c.Accepted)
	}
	if c.Prompt != nil {
		t.Fatal("a caller that did not say it shows prompts got a prompt function")
	}
}

// promptingPerson shows a prompt, then answers.
type promptingPerson struct {
	described
	err error
}

func (p promptingPerson) Confirm(_ context.Context, c presence.Challenge) (presence.Kind, error) {
	if c.Prompt == nil {
		return presence.None, presence.ErrNoCheck
	}
	if err := c.Prompt(presence.Prompt{Text: c.Text, Code: "abc234"}); err != nil {
		return presence.None, presence.ErrCallerGone
	}
	return presence.Terminal, p.err
}

// A caller that says it shows prompts gets the prompt on its connection
// before the answer; the answer follows on the same connection.
func TestThePromptReachesTheCallerBeforeTheAnswer(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = promptingPerson{} }), nil)
	var mu sync.Mutex
	var shown []api.Prompt
	h.show = func(p api.Prompt) error {
		mu.Lock()
		defer mu.Unlock()
		shown = append(shown, p)
		return nil
	}
	req := setReq("show-other-users", "on", false)
	req.Caller.Prompt = true
	wantCode(t, h.mustCall(req), "")
	if len(shown) != 1 || shown[0].Code != "abc234" || !strings.Contains(shown[0].Text, "show-other-users") {
		t.Fatalf("prompts %+v", shown)
	}
	if rows := f.rows(); !strings.Contains(string(rows[0].Args), `"person-check":"terminal"`) {
		t.Fatalf("rows %+v; want the kind of check that said yes", rows)
	}
}

// A client that does not show prompts gets an error, not a hang, when a
// prompt comes anyway.
func TestExchangeRefusesAPromptItCannotShow(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = promptingPerson{} }), nil)
	req := setReq("show-other-users", "on", false)
	req.Caller.Prompt = true
	if _, err := h.call(req); err == nil || !strings.Contains(err.Error(), "prompt") {
		t.Fatalf("err %v; want the prompt refused", err)
	}
}

// A refusal of the person check is written with why, by a caller that is
// not a person.
func TestARefusedPersonCheckIsWrittenWithWhy(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = promptingPerson{err: presence.ErrRefused} }), nil)
	h.show = func(api.Prompt) error { return nil }
	req := setReq("show-other-users", "on", false)
	req.Caller.Prompt = true
	resp := h.mustCall(req)
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Message, "said no") {
		t.Fatalf("message %q", resp.Error.Message)
	}
	rows := f.rows()
	wantRefusals(t, rows, 1, store.WhoAgent)
	if !strings.Contains(string(rows[0].Args), `"person-check":"terminal"`) || rows[0].AgentName != "script" {
		t.Fatalf("row %+v", rows[0])
	}
}

// A yes older than 60 seconds when its call reaches the handler is not
// taken: the call is refused and nothing changes.
func TestACallWhoseYesExpiredDoesNotRun(t *testing.T) {
	f := newFx(t, fxOpts{})
	base := time.Now()
	var mu sync.Mutex
	calls := 0
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), func(s *Server) {
		// begin and grant see base; take sees base plus the life of a yes.
		s.clock = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls >= 3 {
				return base.Add(approvalLife)
			}
			return base
		}
	})
	resp := h.mustCall(setReq("show-other-users", "on", false))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Message, "older than 60 seconds") {
		t.Fatalf("message %q", resp.Error.Message)
	}
	if f.read("config.toml") != "" || len(changeRows(f.rows())) != 0 {
		t.Fatal("a call whose yes expired was applied")
	}
}

// A caller without admin rights cannot grow the audit: its refusals at the
// person tier, agent-marked or not, write no row.
func TestARefusalOfACallerWithoutAdminRightsWritesNoRow(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) {
		c.Person = &fakePerson{yes: true}
		c.PeerOf = asUID(me() + 1000)
	}), nil)
	for range 15 {
		wantCode(t, h.mustCall(request("service uninstall", true)), out.NeedsPerson)
		wantCode(t, h.mustCall(request("service uninstall", false)), out.AdminRequired)
	}
	if rows := f.rows(); len(rows) != 0 {
		t.Fatalf("%d audit rows from an account without admin rights", len(rows))
	}
}

// Repeated refusals of one account, command and kind share a row per
// minute: the first is written, the rest are counted, and the count goes
// into the next row of that kind. Each kind keeps its own first row.
func TestRepeatedRefusalsAreFoldedWithACount(t *testing.T) {
	f := newFx(t, fxOpts{})
	var mu sync.Mutex
	now := time.Now()
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{} }), func(s *Server) {
		s.clock = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
	})
	for range 30 {
		wantCode(t, h.mustCall(request("service uninstall", true)), out.NeedsPerson)
	}
	// Another kind of refusal (the check said no) gets its own first row.
	wantCode(t, h.mustCall(request("service uninstall", false)), out.NeedsPerson)
	rows := f.rows()
	wantRefusals(t, rows, 2, "")
	if !strings.Contains(string(rows[0].Args), `"refusal":"agent"`) || strings.Contains(string(rows[0].Args), "folded") ||
		!strings.Contains(string(rows[1].Args), `"refusal":"said-no"`) {
		t.Fatalf("rows %+v", rows)
	}
	mu.Lock()
	now = now.Add(refusalWindow)
	mu.Unlock()
	wantCode(t, h.mustCall(request("service uninstall", true)), out.NeedsPerson)
	rows = f.rows()
	if len(rows) != 3 || !strings.Contains(string(rows[2].Args), `"folded":"29"`) {
		t.Fatalf("rows %+v; want a third row that counts the 29 folded refusals", rows)
	}
}

func TestRefusalsNote(t *testing.T) {
	var r refusals
	now := time.Now()
	if w, n := r.note("a", now); !w || n != 0 {
		t.Fatalf("first: %v %d", w, n)
	}
	for range 5 {
		if w, _ := r.note("a", now.Add(time.Second)); w {
			t.Fatal("a repeat within the window got a row")
		}
	}
	if w, _ := r.note("b", now); !w {
		t.Fatal("another key shares a row")
	}
	if w, n := r.note("a", now.Add(refusalWindow)); !w || n != 5 {
		t.Fatalf("after the window: %v %d; want a row with 5 folded", w, n)
	}
	if w, n := r.note("a", now.Add(2*refusalWindow)); !w || n != 0 {
		t.Fatalf("the count is not reset: %v %d", w, n)
	}
}
