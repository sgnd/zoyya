//go:build linux || darwin

package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
)

// longNote is a note that alone would fill the text of the person check.
var longNote = strings.Repeat("n", 1000)

// asked runs req for a person who says yes and returns the text they saw.
func asked(t *testing.T, rulesFile string, req api.Request) string {
	t.Helper()
	yes := &fakePerson{yes: true}
	f := newFx(t, fxOpts{rules: rulesFile})
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	wantCode(t, h.mustCall(req), "")
	if len(yes.calls) != 1 {
		t.Fatalf("%d person checks; want one", len(yes.calls))
	}
	return yes.calls[0].Text
}

// The text of each rule command leads with what matters most and never
// holds a note, which could push the rest out of sight.
func TestTheConfirmTextOfARuleCommand(t *testing.T) {
	noted := strings.Replace(twoRules, "action = \"deny\"\n", "action = \"deny\"\nprotected = true\nnote = \""+longNote+"\"\n", 1)
	remove := removeReq(false, "1", "2")
	remove.Approve.Yes = true
	for _, tt := range []struct {
		name, rules string
		req         api.Request
		want        string
	}{
		{"create", "", createReq(false, map[string]string{"program": "/usr/bin/nc", "host": "a.example", "action": "allow", "note": longNote}),
			"create rule 1: --action allow --program /usr/bin/nc --host a.example, its note not shown"},
		{"edit", twoRules, editReq(false, "1", map[string]string{"host": "a.example", "action": "allow", "off": "false", "protected": "true", "note": longNote}),
			"edit rule 1: --action allow --off false --host a.example --protected true, note changed"},
		{"remove", noted, remove,
			"remove 2 rule(s), 1 of them deny or ask, 1 protected: rule 1 (--program /usr/bin/curl --action deny --protected true, its note not shown), " +
				"rule 2 (--host example.com --action allow)"},
		{"import", "", importReq(false, imp(map[string]string{"host": "a.example", "action": "allow", "note": longNote})),
			"import 1 rule(s), 1 of them allow: rule 1 (--host a.example --action allow, its note not shown)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := asked(t, tt.rules, tt.req); got != tt.want {
				t.Errorf("text %q\nwant %q", got, tt.want)
			}
		})
	}
}

// An edit of the note of a protected rule asks a person and says only that
// the note changes.
func TestTheConfirmTextOfANoteAlone(t *testing.T) {
	req := editReq(false, "1", map[string]string{"note": longNote})
	req.Approve.Yes = true
	if got := asked(t, strings.Replace(twoRules, "action = \"deny\"\n", "action = \"deny\"\nprotected = true\n", 1), req); got != "edit rule 1: note changed" {
		t.Errorf("text %q", got)
	}
}

// A change whose text does not fit is refused before anyone is asked, with
// a way on, and nothing is written. A smaller batch of the same runs.
func TestAChangeTooLongToShowIsRefused(t *testing.T) {
	long := "/opt/" + strings.Repeat("p", presence.MaxText)
	many := strings.Repeat("[[rule]]\nprogram = \"/usr/local/bin/some-program\"\nhost = \"some-host.example.com\"\naction = \"deny\"\n\n", 8)
	batch := func(names ...string) api.Request {
		req := removeReq(false, names...)
		req.Approve.Yes = true
		return req
	}
	yes := &fakePerson{yes: true}
	f := newFx(t, fxOpts{rules: many})
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	before := f.read(config.RulesFile)
	for _, tt := range []struct {
		name, hint string
		req        api.Request
	}{
		{"create", "make the rule shorter", createReq(false, map[string]string{"program": long, "action": "allow"})},
		{"edit", "fewer fields", editReq(false, "1", map[string]string{"program": long})},
		{"remove", "smaller batches", batch("1", "2", "3", "4", "5", "6", "7", "8")},
	} {
		resp := h.mustCall(tt.req)
		wantCode(t, resp, out.CodeUsage)
		if !strings.Contains(resp.Error.Hint, tt.hint) {
			t.Errorf("%s: hint %q", tt.name, resp.Error.Hint)
		}
	}
	if len(yes.calls) != 0 || f.read(config.RulesFile) != before {
		t.Fatalf("%d person check(s) for refused changes", len(yes.calls))
	}
	// No person is asked for a rule that tightens, so its length is free.
	wantCode(t, h.mustCall(createReq(true, map[string]string{"program": long, "action": "deny"})), "")
	wantCode(t, h.mustCall(batch("1", "2", "3", "4")), "")
	if len(yes.calls) != 1 || len(yes.calls[0].Text) > presence.MaxText {
		t.Fatalf("person check %+v", yes.calls)
	}
}

// An import leads with its counts, so they stay in sight when the rules
// after them do not all fit.
func TestTheConfirmTextOfAnImportLeadsWithItsCounts(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	var rs []api.ImportRule
	for range 2 {
		rs = append(rs, imp(map[string]string{"program": "/opt/" + strings.Repeat("p", 300+len(rs)), "action": "allow"}))
	}
	n, oe := h.srv.importNeed(context.Background(), Call{Request: importReq(false, rs...)})
	if oe != nil {
		t.Fatal(oe)
	}
	if !strings.HasPrefix(n.Text, "import 2 rule(s), 2 of them allow: ") || len(n.Text) <= presence.MaxText {
		t.Fatalf("text %q", n.Text)
	}
}
