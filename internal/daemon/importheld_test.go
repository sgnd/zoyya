//go:build linux || darwin

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

const heldBefore = `mode = "silent-deny"

[[rule]]
id = "deny-curl"
program = "/usr/bin/curl"
action = "deny"
protected = true
`

const heldAfter = `mode = "silent-allow"

[[rule]]
id = "allow-nc"
program = "/usr/bin/nc"
action = "allow"
protected = true
`

func heldReq(agent bool, file string) api.Request {
	return withArgs("import", agent, `{"held":"`+file+`"}`)
}

// heldFx is a store in which the hand edit after of rules.toml is held.
func heldFx(t *testing.T, before, after string) *fx {
	t.Helper()
	f := newFx(t, fxOpts{rules: before})
	f.put(config.RulesFile, after)
	f.cfg.Reload(context.Background())
	return f
}

// The held parts are for a person: an agent is stopped with the command,
// a no writes nothing, and a dry run says what would move.
func TestImportOfHeldPartsNeedsThePerson(t *testing.T) {
	f := heldFx(t, heldBefore, heldAfter)
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{} }), nil)
	for _, agent := range []bool{true, false} {
		resp := h.mustCall(heldReq(agent, config.RulesFile))
		wantCode(t, resp, out.NeedsPerson)
		if !strings.Contains(resp.Error.Hint, "sudo zoyya import ") || !strings.Contains(resp.Error.Hint, config.RulesFile) {
			t.Errorf("hint %q", resp.Error.Hint)
		}
	}
	dry := heldReq(true, config.RulesFile)
	dry.DryRun = true
	if d := decodeData[api.ImportData](t, h.mustCall(dry)); !d.DryRun || !d.Changed || len(d.Held) != 3 {
		t.Errorf("dry run %+v", d)
	}
	if f.cfg.Current().Mode() != "silent-deny" || f.read(config.RulesFile) != heldAfter {
		t.Fatal("a refused import changed something")
	}
}

// With the person's yes the file is in force whole. The text they confirm
// leads with the mode and the counts, and each undo carries the --yes a
// protected rule needs.
func TestImportAppliesHeldParts(t *testing.T) {
	yes := &fakePerson{yes: true}
	f := heldFx(t, heldBefore, heldAfter)
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	d := decodeData[api.ImportData](t, h.mustCall(heldReq(false, config.RulesFile)))
	if !d.Changed || len(d.Held) != 3 || len(d.Rules) != 1 || d.Rules[0].ID != "allow-nc" {
		t.Fatalf("answer %+v", d)
	}
	want := []string{
		"sudo zoyya rule create --program /usr/bin/curl --action deny --protected true",
		"sudo zoyya rule remove allow-nc --yes",
		"sudo zoyya config set mode silent-deny",
	}
	if strings.Join(d.Undo, "\n") != strings.Join(want, "\n") {
		t.Fatalf("undo %q", d.Undo)
	}
	lead := "apply the held hand edit of rules.toml: mode silent-deny to silent-allow; 1 rule(s) added, 1 of them allow; " +
		"1 rule(s) removed or changed, 1 of them protected; "
	if len(yes.calls) != 1 || !strings.HasPrefix(yes.calls[0].Text, lead) || !strings.Contains(yes.calls[0].Text, "--program /usr/bin/nc") {
		t.Fatalf("person check %+v", yes.calls)
	}
	snap := f.cfg.Current()
	st, _ := snap.File(config.RulesFile)
	if snap.Mode() != "silent-allow" || f.read(config.RulesFile) != heldAfter || len(st.Held) != 0 {
		t.Fatalf("mode %s state %+v", snap.Mode(), st)
	}
	rows := changeRows(f.rows())
	if len(rows) != 2 || rows[0].Command != "import" || !strings.Contains(string(rows[0].Args), `"held":"rules.toml"`) {
		t.Fatalf("rows %+v", rows)
	}
	// Nothing waits any more, so rule commands work again.
	wantCode(t, h.mustCall(createReq(true, map[string]string{"host": "a.example", "action": "deny"})), "")
	wantCode(t, h.mustCall(heldReq(false, config.RulesFile)), out.CodeUsage)
}

func TestImportAppliesHeldSettings(t *testing.T) {
	f := newFx(t, fxOpts{settings: "agent-read = \"off\"\n"})
	f.put(config.SettingsFile, "agent-read = \"on\"\nmake-rules = \"on\"\n")
	f.cfg.Reload(context.Background())
	yes := &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	d := decodeData[api.ImportData](t, h.mustCall(heldReq(false, config.SettingsFile)))
	// config set refuses make-rules, so no undo names it.
	if len(d.Undo) != 1 || d.Undo[0] != "sudo zoyya config set agent-read off" {
		t.Fatalf("undo %q", d.Undo)
	}
	if !strings.Contains(yes.calls[0].Text, `agent-read from "off" to "on"`) || !strings.Contains(yes.calls[0].Text, config.NotInForceText) {
		t.Fatalf("text %q", yes.calls[0].Text)
	}
	if v, _ := f.cfg.Current().Settings().Get("agent-read"); v.Text != "on" {
		t.Fatalf("agent-read %q", v.Text)
	}
}

// What rule create and config set refuse, an import of a hand edit refuses
// too, before a person is asked.
func TestImportOfHeldPartsRefusesWhatIsNotBuilt(t *testing.T) {
	for name, after := range map[string]string{
		"mode ask":        "mode = \"ask\"\n",
		"expires quit":    heldBefore + "\n[[rule]]\nhost = \"a.example\"\naction = \"allow\"\nexpires = \"quit\"\n",
		"another profile": heldBefore + "\n[[rule]]\nhost = \"a.example\"\naction = \"allow\"\nprofile = \"work\"\n",
	} {
		yes := &fakePerson{yes: true}
		f := heldFx(t, heldBefore, after)
		h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
		if resp := h.mustCall(heldReq(false, config.RulesFile)); resp.Error == nil || resp.Error.Code != string(out.NotBuilt) || len(yes.calls) != 0 {
			t.Errorf("%s: %+v, %d person check(s)", name, resp.Error, len(yes.calls))
		}
		if f.cfg.Current().Mode() != "silent-deny" {
			t.Errorf("%s: the mode moved", name)
		}
	}
	f := heldFx(t, heldBefore, heldAfter)
	h := start(t, f.config(nil), nil)
	wantCode(t, h.mustCall(withArgs("import", false, `{"held":"rules.toml","format":"zoyya"}`)), out.CodeUsage)
	wantCode(t, h.mustCall(heldReq(false, "/etc/passwd")), out.CodeUsage)
}

// The undo of an import, a create and an edit carries --yes when the rule
// it changes is protected, so it runs as printed.
func TestUndoOfAProtectedRuleCarriesYes(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	d := decodeData[api.ImportData](t, h.mustCall(importReq(false,
		imp(map[string]string{"host": "a.example", "action": "deny", "protected": "true"}))))
	if len(d.Undo) != 1 || d.Undo[0] != "sudo zoyya rule remove "+d.Rules[0].ID+" --yes" {
		t.Errorf("import: undo %q", d.Undo)
	}
	c := decodeData[api.RuleWriteData](t, h.mustCall(createReq(true, map[string]string{"host": "b.example", "action": "deny", "protected": "true"})))
	if c.Undo[0] != "sudo zoyya rule remove "+c.Rules[0].ID+" --yes" {
		t.Errorf("create: undo %q", c.Undo)
	}
	c = decodeData[api.RuleWriteData](t, h.mustCall(createReq(true, map[string]string{"host": "c.example", "action": "deny"})))
	if c.Undo[0] != "sudo zoyya rule remove "+c.Rules[0].ID {
		t.Errorf("create of a plain rule: undo %q", c.Undo)
	}
}

// doctor names a leftover of an interrupted write with the restart that
// removes it, and a file it will not touch with the reason.
func TestDoctorNamesTemporaryFiles(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	if c := doctorCheck(t, h, "temporary files"); c.Status != api.CheckOK {
		t.Fatalf("%+v", c)
	}
	left := "." + config.RulesFile + ".tmp-0123456789abcdef"
	f.put(left, "half")
	c := doctorCheck(t, h, "temporary files")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, left) || !strings.Contains(c.Fix, "sudo zoyya service start") {
		t.Fatalf("%+v", c)
	}
	p := filepath.Join(f.paths.Dir, left)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", p); err != nil {
		t.Fatal(err)
	}
	c = doctorCheck(t, h, "temporary files")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "is a symbolic link") || !strings.Contains(c.Fix, "by hand") {
		t.Fatalf("%+v", c)
	}
}
