//go:build linux || darwin

package daemon

import (
	"context"
	"strconv"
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
		// While its removal is held the rule stays in force after the rules
		// of the file, so it is rule 2 there, the number `rule show` takes.
		{"held removal", func(t *testing.T) string { return held(t, rule+"\n"+other, other) },
			[]string{"remove rule 2 long (--action deny --program ", "--host a.example"}},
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
	long := strings.Repeat("a", 40) + strings.Repeat("b", 40)
	for _, tt := range []struct {
		value string
		keep  int
		want  string
	}{
		{long, all, long},
		{long, 40, long},
		{long, 6, "\"aaaaaa\"… 68 more bytes …\"bbbbbb\""},
		{long, 0, "… 80 bytes"},
		{"a.example", 0, "a.example"},
		{strings.Repeat("é", 40), 7, "\"ééé\"… 68 more bytes …\"ééé\""},
	} {
		for name, c := range map[string]cut{"host": {0, tt.keep}, "program": {tt.keep, 0}} {
			if got, want := shownFlags([]rules.Field{{Name: name, Value: tt.value}}, c), "--"+name+" "+tt.want; got != want {
				t.Errorf("keep %d: %q, want %q", tt.keep, got, want)
			}
		}
	}
}

// A value is quoted the shorter way that shows it whole.
func TestQuoteShownTakesTheShorterQuotes(t *testing.T) {
	for v, want := range map[string]string{
		"a.example": "a.example",
		"a b":       "'a b'",
		"it's":      "\"it's\"",
		`a\.b`:      `'a\.b'`,
		`say "x"`:   `'say "x"'`,
		"":          "''",
	} {
		if got := quoteShown(v); got != want {
			t.Errorf("%q: %s, want %s", v, got, want)
		}
	}
}

// quotedPattern is a regular expression that fits in the text of the person
// check in double quotes only.
var quotedPattern = "a" + strings.Repeat("'", 150) + "b"

// widePattern is a long one without quotes.
var widePattern = "a" + strings.Repeat("x", 240) + "b"

// A pattern full of quotes is shown whole, in the shorter quotes.
func TestAPatternFullOfQuotesIsShownWhole(t *testing.T) {
	if len(shellQuote(quotedPattern)) <= presence.MaxText {
		t.Fatal("the pattern fits in single quotes too: the test shows nothing")
	}
	got := asked(t, "", createReq(false, map[string]string{"host": quotedPattern, "match": "regex", "action": "allow"}))
	if want := "create rule 1: --action allow --host \"" + quotedPattern + "\" --match regex"; got != want {
		t.Errorf("text %q\nwant %q", got, want)
	}
}

// The other long values give way before the host does.
func TestTheHostIsShortenedLast(t *testing.T) {
	host := strings.Repeat("a.", 100) + "example"
	r := rules.Rule{Program: longPath, Via: longPath, Identity: "signer:" + strings.Repeat("s", 200), Host: host, Action: rules.ActionAllow}
	text, fits := createText(rules.RuleRef{Number: 1, Rule: r})
	if !fits || !strings.Contains(text, "--host "+host) || strings.Count(text, " more bytes …") != 3 {
		t.Errorf("fits %v, text %q", fits, text)
	}
}

// tooWide is a pattern no quotes make short, too long beside many fields.
var tooWide = "a" + strings.Repeat("'\"\"\"", 60) + "b"

// A host pattern that does not fit whole stops a create, an edit, an import
// of one rule and a held addition before anyone is asked. A removal is never
// stopped: there the pattern is shortened and marked.
func TestAPatternThatDoesNotFitIsNeverShortened(t *testing.T) {
	fields := func(action string) map[string]string {
		return map[string]string{"host": tooWide, "match": "regex", "action": action, "program": "/usr/bin/some-program", "via": "/usr/bin/some-tool",
			"port": "10000-20000", "protocol": "tcp", "direction": "outgoing", "priority": "true"}
	}
	const other = "[[rule]]\nid = \"other\"\nhost = \"b.example\"\naction = \"deny\"\n"
	wide := "[[rule]]\nid = \"wide\"\nprogram = \"/usr/bin/some-program\"\nvia = \"/usr/bin/some-tool\"\ndirection = \"out\"\nhost = " +
		strconv.Quote(tooWide) + "\nmatch = \"regex\"\nport = \"10000-20000\"\nprotocol = \"tcp\"\naction = \"deny\"\npriority = true\n"
	for _, tt := range []struct {
		name, before, after string
		req                 api.Request
	}{
		{"create", other, "", createReq(false, fields("allow"))},
		{"edit to it", other, "", editReq(false, "other", fields("allow"))},
		{"import", other, "", importReq(false, imp(fields("deny")))},
		{"held addition", other, other + "\n" + strings.Replace(wide, "\"deny\"", "\"allow\"", 1), heldReq(false, config.RulesFile)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			yes := &fakePerson{yes: true}
			f := newFx(t, fxOpts{rules: tt.before})
			if tt.after != "" {
				f.put(config.RulesFile, tt.after)
				f.cfg.Reload(context.Background())
			}
			h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
			before := f.read(config.RulesFile)
			resp := h.mustCall(tt.req)
			wantCode(t, resp, out.CodeUsage)
			if !strings.Contains(resp.Error.Hint, "split it over two rules") || len(yes.calls) != 0 || f.read(config.RulesFile) != before {
				t.Fatalf("hint %q, %d person check(s)", resp.Error.Hint, len(yes.calls))
			}
		})
	}
	// An agent's narrower deny asks nobody, so nothing bounds it.
	f := newFx(t, fxOpts{rules: other})
	wantCode(t, start(t, f.config(nil), nil).mustCall(createReq(true, fields("deny"))), "")

	text := asked(t, wide, removeReq(false, "wide"))
	if len(text) > presence.MaxText || !strings.Contains(text, "rule 1 wide (--action deny ") || !strings.Contains(text, " more bytes …") {
		t.Errorf("removal: %d bytes, %q", len(text), text)
	}
}

// An edit that leaves the pattern alone shows it whole, and one that
// replaces it may shorten the one that goes, never the one that comes.
func TestAnEditShowsThePatternThatHolds(t *testing.T) {
	was := "w" + strings.Repeat("y", 240) + "z"
	rule := "[[rule]]\nid = \"r\"\nhost = \"" + was + "\"\nmatch = \"regex\"\naction = \"deny\"\n"
	if text := asked(t, rule, editReq(false, "r", map[string]string{"off": "true"})); !strings.Contains(text, "--host "+was) {
		t.Errorf("switched off: %q", text)
	}
	text := asked(t, rule, editReq(false, "r", map[string]string{"host": widePattern}))
	if !strings.Contains(text, "): --host "+widePattern) || len(text) > presence.MaxText || !strings.Contains(text, " more bytes …") {
		t.Errorf("replaced: %q", text)
	}
}

// The longest rule there can be, every value at its limit and full of
// quotes, can still be removed, and with a host that is no pattern also
// created and edited.
func TestTheLongestRuleFits(t *testing.T) {
	quotes := strings.Repeat("'\"", 2000)
	r := rules.Rule{ID: strings.Repeat("i", 64), Program: "/" + quotes, Via: "/" + quotes, Identity: "signer:" + quotes[:200],
		Owner: rules.OwnerSystem, Direction: rules.DirectionOut, Host: quotes[:250], Match: rules.MatchRegex,
		Port: rules.Port{Lo: 10000, Hi: 65535}, Protocol: rules.Protocol{Set: true, Number: 254}, Action: rules.ActionNotify,
		Expires:  rules.Expiry{Kind: rules.ExpiresAt, End: time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)},
		Priority: true, Protected: true, Profile: strings.Repeat("p", 64), Note: longNote, Off: true}
	ref := rules.RuleRef{Number: rules.MaxRules, Rule: r}
	plain := ref
	plain.Rule.Host, plain.Rule.Match = strings.Repeat("a.", 124)+"b", rules.MatchExact
	created, _ := createText(plain)
	edited, _ := editText(plain, plain.Rule, append(rules.FieldValues(plain.Rule), rules.Field{Name: "off", Value: "false"}))
	for name, text := range map[string]string{"create": created, "edit": edited, "remove": removeText([]rules.RuleRef{ref})} {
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
