//go:build linux || darwin

package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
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
			"edit rule 1 deny-curl (--action deny --program /usr/bin/curl): --action allow --off false --host a.example --protected true, note changed"},
		{"remove", noted, remove,
			"remove 2 rule(s), 1 of them deny or ask, 1 protected: rule 1 (--action deny --program /usr/bin/curl --protected true, its note not shown), " +
				"rule 2 (--action allow --host example.com)"},
		{"import", "", importReq(false, imp(map[string]string{"host": "a.example", "action": "allow", "note": longNote})),
			"import 1 rule(s), 1 of them allow: rule 1 (--action allow --host a.example, its note not shown)"},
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
	if got := asked(t, strings.Replace(twoRules, "action = \"deny\"\n", "action = \"deny\"\nprotected = true\n", 1), req); got != "edit rule 1 deny-curl (--action deny --program /usr/bin/curl): note changed" {
		t.Errorf("text %q", got)
	}
}

// A batch whose text does not fit is refused before anyone is asked, with a
// way on, and nothing is written. A smaller batch of the same runs.
func TestABatchTooLongToShowIsRefused(t *testing.T) {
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
	resp := h.mustCall(batch("1", "2", "3", "4", "5", "6", "7", "8"))
	wantCode(t, resp, out.CodeUsage)
	if !strings.Contains(resp.Error.Hint, "smaller batches") || len(yes.calls) != 0 || f.read(config.RulesFile) != before {
		t.Fatalf("hint %q, %d person check(s)", resp.Error.Hint, len(yes.calls))
	}
	wantCode(t, h.mustCall(batch("1", "2", "3", "4")), "")
	if len(yes.calls) != 1 || len(yes.calls[0].Text) > presence.MaxText {
		t.Fatalf("person check %+v", yes.calls)
	}
}

// longPath is a program path that alone is longer than the text of the
// person check.
var longPath = "/opt/first/" + strings.Repeat("p", presence.MaxText) + "/last"

// One rule whose text is too long is never refused: its long values are
// shortened, each with the number of bytes left out, and the rest is whole.
func TestOneLongRuleCanAlwaysBeConfirmed(t *testing.T) {
	rule := "[[rule]]\nid = \"long\"\nprogram = \"" + longPath + "\"\nhost = \"a.example\"\naction = \"deny\"\n"
	fields := map[string]string{"program": longPath, "host": "a.example", "action": "deny"}
	allow := map[string]string{"program": longPath, "host": "a.example", "action": "allow"}
	held := func(t *testing.T, before, after string) string {
		t.Helper()
		yes := &fakePerson{yes: true}
		f := heldFx(t, before, after)
		h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
		wantCode(t, h.mustCall(heldReq(false, config.RulesFile)), "")
		return yes.calls[0].Text
	}
	const other = "[[rule]]\nid = \"other\"\nhost = \"b.example\"\naction = \"deny\"\n"
	for _, tt := range []struct {
		name string
		text func(t *testing.T) string
		has  []string
	}{
		{"create", func(t *testing.T) string { return asked(t, "", createReq(false, allow)) },
			[]string{"create rule 1: --action allow --program ", "--host a.example"}},
		{"edit", func(t *testing.T) string {
			return asked(t, rule, editReq(false, "long", map[string]string{"off": "true"}))
		},
			[]string{"edit rule 1 long (--action deny --program ", "): --off true"}},
		{"edit to it", func(t *testing.T) string {
			return asked(t, other, editReq(false, "other", map[string]string{"program": longPath}))
		}, []string{"edit rule 1 other (--action deny --host b.example): --program "}},
		{"remove", func(t *testing.T) string { return asked(t, rule, removeReq(false, "long")) },
			[]string{"remove 1 rule(s), 1 of them deny or ask, 0 protected: rule 1 long (--action deny --program ", "--host a.example"}},
		{"import", func(t *testing.T) string { return asked(t, "", importReq(false, imp(fields))) },
			[]string{"import 1 rule(s), 0 of them allow: rule 1 (--action deny --program ", "--host a.example"}},
		{"held removal", func(t *testing.T) string { return held(t, rule+"\n"+other, other) },
			[]string{"remove rule 1 long (--action deny --program ", "--host a.example"}},
		{"held addition", func(t *testing.T) string { return held(t, other, other+"\n"+strings.Replace(rule, "deny", "allow", 1)) },
			[]string{"add rule 2 (--action allow --program ", "--host a.example"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			text := tt.text(t)
			if len(text) > presence.MaxText {
				t.Fatalf("%d bytes: the person check cuts it", len(text))
			}
			for _, p := range append(tt.has, "\"/opt/first/", " more bytes …\"", "/last\"") {
				if !strings.Contains(text, p) {
					t.Errorf("no %q in %q", p, text)
				}
			}
		})
	}
}

// The mark gives the exact number of bytes left out, and cuts no character.
func TestShownFlagsShortensAValue(t *testing.T) {
	f := func(v string, keep int) string { return shownFlags([]rules.Field{{Name: "host", Value: v}}, keep) }
	long := strings.Repeat("a", 40) + strings.Repeat("b", 40)
	for _, tt := range []struct {
		value string
		keep  int
		want  string
	}{
		{long, whole, "--host " + long},
		{long, 40, "--host " + long},
		{long, 6, "--host \"aaaaaa\"… 68 more bytes …\"bbbbbb\""},
		{long, 0, "--host … 80 bytes"},
		{"a.example", 0, "--host a.example"},
		{strings.Repeat("'", 12), 12, "--host '" + strings.Repeat(`'\''`, 12) + "'"},
		{strings.Repeat("'", 12), 0, "--host … 12 bytes"},
		{strings.Repeat("é", 40), 7, "--host \"ééé\"… 68 more bytes …\"ééé\""},
	} {
		if got := f(tt.value, tt.keep); got != tt.want {
			t.Errorf("keep %d: %q, want %q", tt.keep, got, tt.want)
		}
	}
}

// The longest rule there can be, every value at its limit and full of
// quotes, still fits once shortened.
func TestTheLongestRuleFits(t *testing.T) {
	quotes := strings.Repeat("'\"", 2000)
	r := rules.Rule{ID: strings.Repeat("i", 64), Program: "/" + quotes, Via: "/" + quotes, Identity: "signer:" + quotes[:200],
		Owner: rules.OwnerSystem, Direction: rules.DirectionOut, Host: quotes[:250], Match: rules.MatchRegex,
		Port: rules.Port{Lo: 10000, Hi: 65535}, Protocol: rules.Protocol{Set: true, Number: 254}, Action: rules.ActionNotify,
		Expires:  rules.Expiry{Kind: rules.ExpiresAt, End: time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)},
		Priority: true, Protected: true, Profile: strings.Repeat("p", 64), Note: longNote, Off: true}
	ref := rules.RuleRef{Number: rules.MaxRules, Rule: r}
	for name, text := range map[string]string{
		"create": createText(ref.Number, rules.FieldValues(r)),
		"edit":   editText(ref, append(rules.FieldValues(r), rules.Field{Name: "off", Value: "false"})),
		"remove": removeText([]rules.RuleRef{ref}),
	} {
		if len(text) > presence.MaxText {
			t.Errorf("%s: %d bytes: %q", name, len(text), text)
		}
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
