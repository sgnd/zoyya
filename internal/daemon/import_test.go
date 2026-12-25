//go:build linux || darwin

package daemon

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

func importReq(agent bool, rs ...api.ImportRule) api.Request {
	b, _ := json.Marshal(api.ImportArgs{Format: "lsrules", Rules: rs})
	return withArgs("import", agent, string(b))
}

func imp(fields map[string]string) api.ImportRule { return api.ImportRule{Fields: fields} }

// An import is for a person, also of rules an agent could create one by
// one: a file may hold allow rules and wide denies. A refused import
// writes nothing.
func TestImportNeedsThePerson(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	for _, agent := range []bool{true, false} {
		resp := h.mustCall(importReq(agent, imp(map[string]string{"host": "a.example", "action": "deny"})))
		wantCode(t, resp, out.NeedsPerson)
	}
	if f.read(config.RulesFile) != twoRules {
		t.Fatal("a refused import wrote rules.toml")
	}
}

// With the person's yes the rules are appended after the local rules, each
// with a new id; a rule like one already there is left out and counted,
// and the undo removes exactly the new rules.
func TestImportAppendsWithThePersonsYes(t *testing.T) {
	yes := &fakePerson{yes: true}
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	resp := h.mustCall(importReq(false,
		imp(map[string]string{"program": "/usr/bin/curl", "action": "deny"}), // like rule 1
		imp(map[string]string{"host": "a.example", "action": "allow"}),
		api.ImportRule{Fields: map[string]string{"ip": "192.0.2.0/24", "action": "deny"}, Off: true},
	))
	d := decodeData[api.ImportData](t, resp)
	if !d.Changed || d.Same != 1 || len(d.Rules) != 2 || d.Rules[0].Number != 3 || d.Rules[1].State != "off" {
		t.Fatalf("answer %+v", d)
	}
	if len(d.Undo) != 1 || d.Undo[0] != "sudo zoyya rule remove "+d.Rules[0].ID+" "+d.Rules[1].ID {
		t.Fatalf("undo %q", d.Undo)
	}
	got := f.read(config.RulesFile)
	if !strings.HasPrefix(got, twoRules) || !strings.Contains(got, `host = "a.example"`) || !strings.Contains(got, "enabled = false") {
		t.Fatalf("rules.toml = %q", got)
	}
	if len(yes.calls) != 1 || !strings.Contains(yes.calls[0].Text, "--host a.example --action allow") {
		t.Fatalf("person check %+v", yes.calls)
	}
	rows := f.rows()
	if len(rows) < 2 || rows[len(rows)-2].Command != "import" || !strings.Contains(string(rows[len(rows)-2].Args), `"rules":"2"`) {
		t.Fatalf("rows %+v", rows)
	}
}

// zoyyad checks each rule again: fields that make no rule, what this
// release does not carry, and an end that has passed are refused, and so
// is an import that would leave nothing to add.
func TestImportChecksEveryRuleAgain(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	for _, c := range []struct {
		name string
		req  api.Request
		code out.Code
	}{
		{"no rule", importReq(false), out.CodeUsage},
		{"bad field", importReq(false, imp(map[string]string{"action": "deny", "port": "99999"})), out.RuleInvalid},
		{"unknown field", importReq(false, imp(map[string]string{"action": "deny", "id": "r-1"})), out.RuleInvalid},
		{"coming soon", importReq(false, imp(map[string]string{"action": "deny", "host": "a.example", "direction": "incoming"})), out.NotBuilt},
		{"ended", importReq(false, imp(map[string]string{"action": "deny", "host": "a.example", "expires": "2000-01-01T00:00:00Z"})), out.CodeUsage},
		{"all there", importReq(false, imp(map[string]string{"host": "example.com", "action": "allow"})), ""},
	} {
		resp := h.mustCall(c.req)
		wantCode(t, resp, c.code)
		if c.code == "" {
			if d := decodeData[api.ImportData](t, resp); d.Changed || d.Same != 1 {
				t.Errorf("%s: %+v", c.name, d)
			}
		}
		if f.read(config.RulesFile) != twoRules {
			t.Fatalf("%s: rules.toml changed", c.name)
		}
	}
}

// The text the person confirms leads with the counts, names the first rules, and the
// count of the rest.
func TestImportConfirmTextIsBounded(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	var rs []api.ImportRule
	for i := range 30 {
		rs = append(rs, imp(map[string]string{"host": "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example", "action": "deny"}))
	}
	n, oe := h.srv.importNeed(context.Background(), Call{Request: importReq(false, rs...)})
	if oe != nil {
		t.Fatal(oe)
	}
	if !strings.Contains(n.Text, "import 30 rule(s)") || !strings.Contains(n.Text, "and 25 more") || strings.Count(n.Text, "--host") != 5 {
		t.Fatalf("text %q", n.Text)
	}
}
