//go:build linux || darwin

package daemon

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/store"
)

func createReq(agent bool, fields map[string]string) api.Request {
	b, _ := json.Marshal(api.RuleChangeArgs{Fields: fields})
	return withArgs("rule create", agent, string(b))
}

func editReq(agent bool, name string, fields map[string]string) api.Request {
	b, _ := json.Marshal(api.RuleChangeArgs{Name: name, Fields: fields})
	return withArgs("rule edit", agent, string(b))
}

func removeReq(agent bool, names ...string) api.Request {
	b, _ := json.Marshal(api.RuleRemoveArgs{Names: names})
	return withArgs("rule remove", agent, string(b))
}

const twoRules = `[[rule]]
id = "deny-curl"
program = "/usr/bin/curl"
action = "deny"

[[rule]]
id = "allow-example"
host = "example.com"
action = "allow"
`

// An agent may create a rule that tightens: it is written after its audit
// row, and the answer names the rule and the command that undoes it.
func TestRuleCreateByAnAgentWritesADenyRule(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	d := decodeData[api.RuleWriteData](t, h.mustCall(createReq(true, map[string]string{
		"program": "curl", "host": "tracker.example", "action": "deny"})))
	if !d.Changed || len(d.Rules) != 1 || d.Rules[0].Number != 3 || d.Rules[0].State != "on" {
		t.Fatalf("answer %+v", d)
	}
	// The new rule gets an id, so its undo names it and not a number
	// that moves when a rule above it is removed.
	id := d.Rules[0].ID
	if !regexp.MustCompile(`^r-[0-9a-f]{16}$`).MatchString(id) || len(d.Undo) != 1 || d.Undo[0] != "sudo zoyya rule remove "+id {
		t.Fatalf("id %q undo %q", id, d.Undo)
	}
	if got := f.read(config.RulesFile); !strings.HasSuffix(got, "[[rule]]\nid = \""+id+"\"\nprogram = \"curl\"\nhost = \"tracker.example\"\naction = \"deny\"\n") {
		t.Fatalf("rules.toml = %q", got)
	}
	rows := f.rows()
	if len(rows) != 2 || rows[0].Command != "rule create" || rows[0].Who != store.WhoAgent || rows[1].Outcome != store.OutcomeOK {
		t.Fatalf("rows %+v", rows)
	}
	if string(rows[0].Args) != `{"action":"deny","host":"tracker.example","program":"curl"}` {
		t.Fatalf("args %s", rows[0].Args)
	}
	checkSnakeKeys(t, d)
}

// Every create that can let a connection pass, or that stops every
// connection, is for a person: an agent is stopped with the exact command,
// and nothing is written.
func TestRuleCreateThatLoosensIsForAPerson(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	for _, c := range []struct {
		fields map[string]string
		hint   string
	}{
		{map[string]string{"program": "curl", "action": "allow"}, "sudo zoyya rule create --program curl --action allow"},
		{map[string]string{"action": "deny"}, "sudo zoyya rule create --action deny"},
		{map[string]string{"program": "*", "ip": "0.0.0.0/0", "action": "ask"}, "--ip 0.0.0.0/0 --action ask"},
		// Wide destinations for every program: the reader's probe and its kin.
		{map[string]string{"host": "*", "action": "deny"}, "--host '*' --action deny"},
		{map[string]string{"ip": "0.0.0.0/1", "action": "deny"}, "--ip 0.0.0.0/1"},
		{map[string]string{"ip": "10.0.0.0/23", "action": "deny"}, "--ip 10.0.0.0/23"},
		{map[string]string{"net": "dns", "action": "deny"}, "--net dns"},
		{map[string]string{"port": "443", "action": "deny"}, "--port 443"},
		{map[string]string{"host": "com", "action": "deny"}, "--host com"},
		{map[string]string{"host": ".*", "match": "regex", "action": "ask"}, "--match regex"},
		// A public suffix is a registry: a deny on it stops many owners.
		{map[string]string{"host": "co.uk", "action": "deny"}, "--host co.uk"},
		{map[string]string{"host": "github.io", "action": "deny"}, "--host github.io"},
	} {
		before := f.read(config.RulesFile)
		resp := h.mustCall(createReq(true, c.fields))
		wantCode(t, resp, out.NeedsPerson)
		if !strings.Contains(resp.Error.Hint, c.hint) {
			t.Errorf("%v: hint %q", c.fields, resp.Error.Hint)
		}
		if f.read(config.RulesFile) != before {
			t.Errorf("%v: a refused create wrote rules.toml", c.fields)
		}
	}
	// A deny for any program to one host tightens, and so do hide and notify.
	for _, fields := range []map[string]string{
		{"host": "example.org", "action": "deny"},
		{"host": "me.github.io", "action": "deny"},
		{"ip": "192.0.2.0/24", "action": "deny"},
		{"program": "curl", "net": "dns", "action": "deny"},
		{"program": "curl", "action": "hide"},
		{"net": "local", "action": "notify"},
	} {
		wantCode(t, h.mustCall(createReq(true, fields)), "")
	}
}

func TestRuleCreateDryRunWritesNothing(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	req := createReq(true, map[string]string{"program": "curl", "action": "allow"})
	req.DryRun = true
	resp := h.mustCall(req)
	d := decodeData[api.RuleWriteData](t, resp)
	if !d.DryRun || !d.Changed || d.Rules[0].Number != 3 {
		t.Fatalf("answer %+v", d)
	}
	if !strings.Contains(strings.Join(resp.Meta.WouldNeed, ","), "person") {
		t.Fatalf("would need %q", resp.Meta.WouldNeed)
	}
	if f.read(config.RulesFile) != twoRules || len(f.rows()) != 0 {
		t.Fatal("a dry run wrote")
	}
}

// A span ends at the time of the change plus the span: the file holds an
// end time, so nothing has to be remembered to end the rule.
func TestRuleCreateTemporaryRuleHoldsItsEndTime(t *testing.T) {
	f := newFx(t, fxOpts{})
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var at atomic.Int64
	at.Store(now.Unix())
	h := start(t, f.config(nil), func(s *Server) { s.clock = func() time.Time { return time.Unix(at.Load(), 0) } })
	d := decodeData[api.RuleWriteData](t, h.mustCall(createReq(true, map[string]string{"host": "example.org", "action": "deny", "expires": "90m"})))
	if got := f.read(config.RulesFile); !strings.Contains(got, `expires = "2026-12-25T11:30:00Z"`) {
		t.Fatalf("rules.toml = %q", got)
	}
	if d.Rules[0].State != "on" {
		t.Fatalf("state %q", d.Rules[0].State)
	}
	at.Store(now.Add(2 * time.Hour).Unix())
	list := decodeData[api.RuleListData](t, h.mustCall(request("rule list", true)))
	if len(list.Rules) != 1 || list.Rules[0].State != "ended" {
		t.Fatalf("list %+v", list)
	}
}

func TestRuleCreateRefusesWhatIsNotBuiltAndBadFields(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	for _, fields := range []map[string]string{
		{"action": "deny", "host": "a.example", "profile": "work"},
		{"action": "deny", "host": "a.example", "group": "streaming"},
		{"action": "deny", "host": "a.example", "direction": "incoming"},
		{"action": "deny", "host": "a.example", "expires": "quit"},
	} {
		wantCode(t, h.mustCall(createReq(true, fields)), out.NotBuilt)
	}
	resp := h.mustCall(createReq(true, map[string]string{"action": "deny", "port": "70000"}))
	wantCode(t, resp, out.RuleInvalid)
	if !strings.Contains(resp.Error.Message, "--port") {
		t.Fatalf("message %q", resp.Error.Message)
	}
	wantCode(t, h.mustCall(createReq(true, map[string]string{"action": "deny", "host": "a.example", "expires": "2020-01-01T00:00:00Z"})), out.CodeUsage)
	if f.read(config.RulesFile) != "" {
		t.Fatal("a refused create wrote rules.toml")
	}
}

func TestRuleListShowAndCheck(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules + "\n[[rule]]\nid = \"web\"\nhost = \"github.com\"\nport = 443\naction = \"allow\"\nenabled = false\n"})
	h := start(t, f.config(nil), nil)
	list := decodeData[api.RuleListData](t, h.mustCall(request("rule list", true)))
	if len(list.Rules) != 3 || list.Mode != "silent-allow" {
		t.Fatalf("list %+v", list)
	}
	// The order in which they win: the exact host with a port before the
	// domain, any host last.
	if list.Rules[0].ID != "web" || list.Rules[0].State != "off" || list.Rules[2].Number != 1 {
		t.Fatalf("order %+v", list.Rules)
	}
	found := decodeData[api.RuleListData](t, h.mustCall(withArgs("rule list", true, `{"kind":"user","find":"CURL"}`)))
	if len(found.Rules) != 1 || found.Rules[0].Number != 1 {
		t.Fatalf("find %+v", found)
	}
	wantCode(t, h.mustCall(withArgs("rule list", true, `{"kind":"platform"}`)), out.CodeUsage)

	show := decodeData[api.RuleShowData](t, h.mustCall(withArgs("rule show", true, `{"name":"web"}`)))
	if show.Rule.Number != 3 || !strings.Contains(show.Why, "--off=false") {
		t.Fatalf("show %+v", show)
	}
	show = decodeData[api.RuleShowData](t, h.mustCall(withArgs("rule show", true, `{"name":"1"}`)))
	if len(show.Notes) != 1 || show.Notes[0].Kind != "unknown-program" {
		t.Fatalf("notes %+v", show.Notes)
	}
	wantCode(t, h.mustCall(withArgs("rule show", true, `{"name":"9"}`)), out.RuleNotFound)
	wantCode(t, h.mustCall(withArgs("rule show", true, `{"name":"nope"}`)), out.RuleNotFound)

	check := decodeData[api.RuleCheckData](t, h.mustCall(request("rule check", true)))
	if check.Rules != 3 || len(check.Notes) != 1 || check.Notes[0].Number != 1 || check.Notes[0].Origin != "local" {
		t.Fatalf("check %+v", check)
	}
}

// rule edit: an agent may change the note and the protection; any other
// field, or --off, is for a person. A protected rule needs the person for an
// agent, and --yes for any other caller.
func TestRuleEditTiers(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	// A person at a terminal says yes at the person check.
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	d := decodeData[api.RuleWriteData](t, h.mustCall(editReq(true, "1", map[string]string{"note": "a shell tool", "protected": "true"})))
	if d.Undo[0] != "sudo zoyya rule edit deny-curl --note '' --protected false --yes" {
		t.Fatalf("undo %q", d.Undo)
	}
	for _, fields := range []map[string]string{{"host": "example.org"}, {"off": "true"}, {"action": "allow"}} {
		wantCode(t, h.mustCall(editReq(true, "2", fields)), out.NeedsPerson)
	}
	before := f.read(config.RulesFile)
	// For an agent a protected rule needs the person, who runs the command
	// with --yes in their own terminal.
	resp := h.mustCall(editReq(true, "1", map[string]string{"note": "x"}))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "`sudo zoyya rule edit deny-curl --note x --yes`") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	if f.read(config.RulesFile) != before {
		t.Fatal("a refused edit wrote")
	}
	resp = h.mustCall(editReq(false, "1", map[string]string{"note": "x"}))
	wantCode(t, resp, out.ProtectedTarget)
	if !strings.Contains(resp.Error.Hint, "`sudo zoyya rule edit deny-curl --note x --yes`") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	// The hint names the person check: the flag alone confirms nothing.
	if !strings.Contains(resp.Error.Hint, "confirms it at the person check") || strings.Contains(resp.Error.Hint, "if a person said yes") {
		t.Fatalf("hint %q does not name the person check", resp.Error.Hint)
	}
	req := editReq(false, "1", map[string]string{"note": "x"})
	req.Approve.Yes = true
	wantCode(t, h.mustCall(req), "")
	if !strings.Contains(f.read(config.RulesFile), `note = "x"`) {
		t.Fatal("the edit with --yes did not write")
	}
	wantCode(t, h.mustCall(editReq(true, "1", map[string]string{})), out.CodeUsage)
	// A person's change of a protected rule needs --yes too: it is asked
	// before the person check, so nobody is asked for nothing.
	wantCode(t, h.mustCall(editReq(false, "1", map[string]string{"host": "example.org"})), out.ProtectedTarget)
}

// rule remove: an agent may remove a rule that allows; a deny rule is for
// a person; more than three at once need the person for an agent, and --yes
// for any other caller.
func TestRuleRemoveTiers(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	// A person at a terminal says yes at the person check.
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	wantCode(t, h.mustCall(removeReq(true, "1")), out.NeedsPerson)
	d := decodeData[api.RuleWriteData](t, h.mustCall(removeReq(true, "2")))
	if d.Undo[0] != "sudo zoyya rule create --host example.com --action allow" {
		t.Fatalf("undo %q", d.Undo)
	}
	if strings.Contains(f.read(config.RulesFile), "example.com") {
		t.Fatal("the rule is still there")
	}
	for range 4 {
		wantCode(t, h.mustCall(createReq(true, map[string]string{"program": "curl", "action": "hide"})), "")
	}
	resp := h.mustCall(removeReq(true, "2", "3", "4", "5"))
	wantCode(t, resp, out.NeedsPerson)
	wantCode(t, h.mustCall(removeReq(false, "2", "3", "4", "5")), out.ConfirmRequired)
	req := removeReq(false, "2", "3", "4", "5")
	req.Approve.Yes = true
	d = decodeData[api.RuleWriteData](t, h.mustCall(req))
	if len(d.Rules) != 4 || len(d.Undo) != 4 {
		t.Fatalf("answer %+v", d)
	}
	if got := f.read(config.RulesFile); got != "[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n" {
		t.Fatalf("rules.toml = %q", got)
	}
	wantCode(t, h.mustCall(removeReq(true, "9")), out.RuleNotFound)
}

// An undo line names the rule by its id: after a rule above it is removed,
// the undo of an edit still changes the rule that was edited, and the
// command of the edit names that rule too.
func TestUndoStaysRightAfterARuleAboveIsRemoved(t *testing.T) {
	f := newFx(t, fxOpts{rules: "[[rule]]\nid = \"allow-example\"\nhost = \"example.com\"\naction = \"allow\"\n\n" +
		"[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n"})
	h := start(t, f.config(nil), nil)
	d := decodeData[api.RuleWriteData](t, h.mustCall(editReq(true, "2", map[string]string{"note": "kept"})))
	if d.Undo[0] != "sudo zoyya rule edit deny-curl --note ''" {
		t.Fatalf("undo %q", d.Undo)
	}
	rows := f.rows()
	if string(rows[len(rows)-2].Args) != `{"name":"deny-curl","note":"kept"}` {
		t.Fatalf("args %s", rows[len(rows)-2].Args)
	}
	wantCode(t, h.mustCall(removeReq(true, "allow-example")), "")
	// The edited rule is now rule 1; its undo line still finds it.
	wantCode(t, h.mustCall(editReq(true, "deny-curl", map[string]string{"note": ""})), "")
	if got := f.read(config.RulesFile); got != "[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n" {
		t.Fatalf("rules.toml = %q", got)
	}
	wantCode(t, h.mustCall(editReq(true, "allow-example", map[string]string{"note": "x"})), out.RuleNotFound)
}

// Removing more than three rules needs --yes also when they are deny rules
// a person removes; the confirm text names each rule by its fields.
func TestRuleRemoveOfManyDenyRulesNeedsYesAndNamesThem(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules + strings.Repeat("\n[[rule]]\nhost = \"a.example\"\naction = \"deny\"\n", 3)})
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(removeReq(false, "1", "3", "4", "5")), out.ConfirmRequired)
	n, oe := h.srv.ruleRemoveNeed(context.Background(), Call{Request: removeReq(false, "1", "2")})
	if oe != nil {
		t.Fatal(oe)
	}
	if !strings.Contains(n.Text, "rule 1 (--program /usr/bin/curl --action deny)") || !strings.Contains(n.Text, "rule 2 (--host example.com --action allow)") {
		t.Fatalf("text %q", n.Text)
	}
}

// A public suffix is a registry of many owners, not one domain: a deny or
// ask for every program on it is wide. Rows from the public suffix list
// (ICANN and private sections) and their narrow neighbours.
func TestCreateLoosensOnAPublicSuffix(t *testing.T) {
	for _, c := range []struct {
		r    rules.Rule
		want bool
	}{
		{rules.Rule{Host: "co.uk", Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "github.io", Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "com.au", Action: rules.ActionAsk}, true},
		{rules.Rule{Host: "blogspot.com", Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "CO.UK", Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "co.uk", Match: rules.MatchExact, Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "*.co.uk", Match: rules.MatchGlob, Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "*.x*.github.io", Match: rules.MatchGlob, Action: rules.ActionDeny}, true},
		{rules.Rule{Host: "bbc.co.uk", Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "me.github.io", Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "*.bbc.co.uk", Match: rules.MatchGlob, Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "tracker.example", Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "printer", Match: rules.MatchExact, Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "co.uk", Program: "/usr/bin/curl", Action: rules.ActionDeny}, false},
		{rules.Rule{Host: "co.uk", Action: rules.ActionHide}, false},
	} {
		if got := createLoosens(c.r); got != c.want {
			t.Errorf("%s %s %s: got %v, want %v", c.r.Program, c.r.Host, c.r.Action, got, c.want)
		}
	}
}
