//go:build linux || darwin

package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/wayin"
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
// names the mode and every rule, and each undo carries the --yes a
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
	text := "apply the held hand edit of rules.toml: mode silent-deny to silent-allow; " +
		"add rule 1 (--program /usr/bin/nc --action allow --protected true); remove rule 1 (--program /usr/bin/curl --action deny --protected true)"
	if len(yes.calls) != 1 || yes.calls[0].Text != text {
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

// held plans the import of file as its evaluator does, for a caller with
// admin rights.
func held(t *testing.T, h *harness, file string) (Need, *out.Error) {
	t.Helper()
	return h.srv.importHeldNeed(context.Background(), Call{Identity: Identity{Admin: true}}, api.ImportArgs{Held: file})
}

// With every setting changed at once, each one that loosens is in the text
// the person check shows, and what is left out is counted.
func TestTheHeldTextShowsEverySettingThatLoosens(t *testing.T) {
	f := newFx(t, fxOpts{settings: "agent-read = \"off\"\n"})
	f.put(config.SettingsFile, "profile = \"office\"\nask-scope = \"host\"\nallow-platform = \"on\"\nallow-installed = \"on\"\n"+
		"allow-dns = \"off\"\nallow-localhost = \"off\"\nallow-simulators = \"on\"\nmake-rules = \"on\"\nunknown-network = \"ask\"\n"+
		"show-other-users = \"on\"\nagent-read = \"on\"\nretention = \"7d\"\ndns.resolver = \"https://dns.example/dns-query\"\n"+
		"dns.fallback = \"https://dns.example/other-query\"\ndns.except = [\"corp.example\", \"lan\"]\n")
	f.cfg.Reload(context.Background())
	h := start(t, f.config(nil), nil)
	n, oe := held(t, h, config.SettingsFile)
	if oe != nil {
		t.Fatal(oe)
	}
	if len(n.Text) > presence.MaxText {
		t.Fatalf("the person check cuts a text of %d bytes", len(n.Text))
	}
	for _, p := range []string{"profile from", "allow-dns from", "allow-localhost from", "show-other-users from", "agent-read from", "retention from"} {
		if !strings.Contains(n.Text, p) {
			t.Errorf("the text leaves out %q: %q", p, n.Text)
		}
	}
	if !strings.Contains(n.Text, " more setting(s) that tighten or are "+config.NotInForceText) {
		t.Errorf("the text does not count what it leaves out: %q", n.Text)
	}
}

// Rules that do not all fit are refused before a person is asked; a part of
// them that fits applies. A long note takes no room.
func TestAHeldEditTooLargeToShowIsRefused(t *testing.T) {
	allow := func(n int) string {
		text := heldBefore
		for i := range n {
			text += fmt.Sprintf("\n[[rule]]\nprogram = \"/usr/local/bin/program-%d\"\nhost = \"host-%d.example.com\"\naction = \"allow\"\n", i, i)
		}
		return text
	}
	yes := &fakePerson{yes: true}
	f := heldFx(t, heldBefore, allow(8))
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	resp := h.mustCall(heldReq(false, config.RulesFile))
	wantCode(t, resp, out.CodeUsage)
	if !strings.Contains(resp.Error.Hint, "in parts") || len(yes.calls) != 0 || f.read(config.RulesFile) != allow(8) {
		t.Fatalf("hint %q, %d person check(s)", resp.Error.Hint, len(yes.calls))
	}
	f.put(config.RulesFile, allow(3)+"note = \""+strings.Repeat("n", 900)+"\"\n")
	f.cfg.Reload(context.Background())
	wantCode(t, h.mustCall(heldReq(false, config.RulesFile)), "")
	if len(yes.calls) != 1 || len(yes.calls[0].Text) > presence.MaxText || !strings.Contains(yes.calls[0].Text, "program-2") ||
		!strings.Contains(yes.calls[0].Text, "its note not shown") {
		t.Fatalf("person check %+v", yes.calls)
	}
}

// An edit that changes a deny rule and keeps its id cannot apply in part, so
// it is held whole, a stricter mode included.
const (
	wholeBefore = "mode = \"silent-allow\"\n\n[[rule]]\nid = \"d\"\nprogram = \"/usr/bin/nc\"\nport = 80\naction = \"deny\"\n"
	wholeAfter  = "\n[[rule]]\nid = \"d\"\nprogram = \"/usr/bin/nc\"\nport = 81\naction = \"deny\"\n"
	keepsTunnel = "\n[[rule]]\nid = \"t\"\nprogram = \"/usr/sbin/tailscaled\"\naction = \"allow\"\n"
)

// The check before a strict mode judges the rules the import puts in force:
// the allow rule for the tunnel that the edit adds counts, the one it takes
// out does not.
func TestAHeldStrictModeIsJudgedWithTheRulesOfTheFile(t *testing.T) {
	for _, tt := range []struct {
		name, before, after string
		code                out.Code
	}{
		{"the edit adds the rule", wholeBefore, "mode = \"silent-deny\"\n" + wholeAfter + keepsTunnel, ""},
		{"the edit takes the rule out", wholeBefore + keepsTunnel, "mode = \"silent-deny\"\n" + wholeAfter, out.LockoutDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, h, yes := guardFx(t, tt.before, tailscale)
			f.put(config.RulesFile, tt.after)
			if snap := f.cfg.Reload(context.Background()); snap.Mode() != "silent-allow" {
				t.Fatalf("mode %s before the import; the edit is not held whole", snap.Mode())
			}
			resp := h.mustCall(heldReq(false, config.RulesFile))
			wantCode(t, resp, tt.code)
			if tt.code != "" {
				if len(yes.calls) != 0 || !strings.Contains(resp.Error.Hint, "to the file") || f.cfg.Current().Mode() != "silent-allow" {
					t.Fatalf("hint %q, %d person check(s)", resp.Error.Hint, len(yes.calls))
				}
				return
			}
			d := decodeData[api.ImportData](t, resp)
			if d.Strict == nil || !d.Strict.Session.Kept || !hasText(d.Strict.Warnings, "a login that needs the network") {
				t.Fatalf("strict %+v", d.Strict)
			}
		})
	}
}

// block-all from an import waits for its confirmation, and the answer and
// the text the person confirms say so.
func TestAHeldBlockAllSaysThatItGoesBack(t *testing.T) {
	f, h, yes := guardFx(t, wholeBefore, wayin.Way{Kind: wayin.Local})
	f.put(config.RulesFile, "mode = \"block-all\"\n"+wholeAfter)
	f.cfg.Reload(context.Background())
	d := decodeData[api.ImportData](t, h.mustCall(heldReq(false, config.RulesFile)))
	if d.Waits == nil || d.Waits.To != "silent-allow" || d.Waits.At.IsZero() || d.Strict == nil || len(d.Strict.Cuts) == 0 {
		t.Fatalf("waits %+v strict %+v", d.Waits, d.Strict)
	}
	if !strings.Contains(yes.calls[0].Text, "goes back after 60 seconds unless confirmed") {
		t.Fatalf("text %q", yes.calls[0].Text)
	}
}

// Every undo printed can run: a mode, a rule or a setting that no command
// brings back is named with the reason instead.
func TestAHeldImportNamesWhatNoCommandUndoes(t *testing.T) {
	const ended = "\n[[rule]]\nid = \"e\"\nhost = \"e.example\"\naction = \"deny\"\nexpires = \"2020-01-01T00:00:00Z\"\n"
	const off = "\n[[rule]]\nid = \"o\"\nhost = \"o.example\"\naction = \"deny\"\nenabled = false\n"
	f := heldFx(t, "mode = \"ask\"\n"+strings.TrimPrefix(wholeBefore, "mode = \"silent-allow\"\n")+ended+off, "mode = \"silent-allow\"\n"+wholeAfter)
	h := start(t, f.config(nil), nil)
	n, oe := held(t, h, config.RulesFile)
	if oe != nil {
		t.Fatal(oe)
	}
	d := n.Preview.(api.ImportData)
	undo, without := strings.Join(d.Undo, "\n"), strings.Join(d.NoUndo, "\n")
	if undo != "sudo zoyya rule create --program /usr/bin/nc --port 80 --action deny\nsudo zoyya rule remove d" {
		t.Errorf("undo %q", undo)
	}
	for _, p := range []string{"mode ask: Coming soon", "rule e, taken out: its end time has passed", "rule o, taken out: it was switched off"} {
		if !strings.Contains(without, p) {
			t.Errorf("no undo %q; want %q", without, p)
		}
	}
}
