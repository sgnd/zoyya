//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

func wantOut(t *testing.T, err error, code out.Code) {
	t.Helper()
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(code) {
		t.Fatalf("err %v; want %s", err, code)
	}
}

const heldEdit = `mode = "silent-allow"

[[rule]]
id = "allow-nc"
program = "/usr/bin/nc"
action = "allow"
`

// The plan names what moves against the content in force, and applying it
// puts the file in force whole, with nothing held and the next change free.
func TestPlanHeldAppliesTheWholeHandEdit(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	f.put(RulesFile, heldEdit)
	s.Reload(context.Background())
	p, err := s.PlanHeld(RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if p.OldMode != rules.ModeSilentDeny || p.NewMode != rules.ModeSilentAllow || len(p.Parts) != 3 || !p.Loosens {
		t.Fatalf("plan %+v", p)
	}
	if len(p.Added) != 1 || p.Added[0].Rule.ID != "allow-nc" || len(p.Removed) != 1 || p.Removed[0].Rule.ID != "deny-curl" {
		t.Fatalf("added %+v removed %+v", p.Added, p.Removed)
	}
	if s.Current().Mode() != rules.ModeSilentDeny {
		t.Fatal("planning changed what is in force")
	}
	snap, err := s.ApplyChange(context.Background(), p.SettingChange)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Mode() != rules.ModeSilentAllow || mustMarshal(t, snap.Local()) != heldEdit || len(state(t, snap, RulesFile).Held) != 0 {
		t.Fatalf("mode %s rules %+v state %+v", snap.Mode(), snap.Local().Rules, state(t, snap, RulesFile))
	}
	// It survives a restart: the last good copy is the new content.
	if again := f.open().Current(); again.Mode() != rules.ModeSilentAllow || len(state(t, again, RulesFile).Held) != 0 {
		t.Fatalf("after a restart: %s %+v", again.Mode(), state(t, again, RulesFile))
	}
}

func TestPlanHeldOfSettings(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "agent-read = \"off\"\n")
	s := f.open()
	f.put(SettingsFile, "agent-read = \"on\"\nretention = \"60d\"\n")
	s.Reload(context.Background())
	p, err := s.PlanHeld(SettingsFile)
	if err != nil {
		t.Fatal(err)
	}
	// The longer retention tightened, so it is in force already.
	if len(p.Settings) != 1 || p.Settings[0].Key != "agent-read" || p.Settings[0].Old.Text != "off" || p.Settings[0].New.Text != "on" {
		t.Fatalf("settings %+v", p.Settings)
	}
	snap, err := s.ApplyChange(context.Background(), p.SettingChange)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := snap.Settings().Get("agent-read"); v.Text != "on" || len(state(t, snap, SettingsFile).Held) != 0 {
		t.Fatalf("agent-read %q state %+v", v.Text, state(t, snap, SettingsFile))
	}
}

// Removing the file is a hand edit too: its import has a file that is not
// there as its base.
func TestPlanHeldOfARemovedFile(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	if err := os.Remove(filepath.Join(f.paths.Dir, RulesFile)); err != nil {
		t.Fatal(err)
	}
	s.Reload(context.Background())
	p, err := s.PlanHeld(RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if p.Base != BaseAbsent || len(p.Removed) != 1 || p.NewMode != rules.ModeSilentAllow {
		t.Fatalf("plan %+v", p)
	}
	snap, err := s.ApplyChange(context.Background(), p.SettingChange)
	if err != nil || len(snap.Local().Rules) != 0 {
		t.Fatalf("err %v", err)
	}
}

// Nothing held, a file that moved since zoyyad read it or since the plan,
// and a name that is no config file are refused.
func TestPlanHeldRefuses(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	_, err := s.PlanHeld(RulesFile)
	wantOut(t, err, out.CodeUsage)
	_, err = s.PlanHeld("../rules.toml")
	wantOut(t, err, out.CodeUsage)

	f.put(RulesFile, heldEdit)
	s.Reload(context.Background())
	p, err := s.PlanHeld(RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	f.put(RulesFile, heldEdit+"\n[[rule]]\naction = \"allow\"\n")
	_, err = s.PlanHeld(RulesFile)
	wantOut(t, err, out.RuleChanged)
	_, err = s.ApplyChange(context.Background(), p.SettingChange)
	wantOut(t, err, out.RuleChanged)
	if s.Current().Mode() != rules.ModeSilentDeny {
		t.Fatal("a refused import changed the mode")
	}
	// A file others can write is not read, whatever it holds.
	if err := os.Chmod(filepath.Join(f.paths.Dir, RulesFile), 0o666); err != nil {
		t.Fatal(err)
	}
	_, err = s.PlanHeld(RulesFile)
	wantOut(t, err, out.ConfigInvalid)
}

// A rule the edit keeps is neither added nor removed.
func TestPlanHeldLeavesOutARuleThatDidNotMove(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	f.put(RulesFile, denyCurl+"\n[[rule]]\nid = \"allow-nc\"\nprogram = \"/usr/bin/nc\"\naction = \"allow\"\n")
	s.Reload(context.Background())
	p, err := s.PlanHeld(RulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Added) != 1 || p.Added[0].Rule.ID != "allow-nc" || p.Added[0].Number != 2 || len(p.Removed) != 0 {
		t.Fatalf("added %+v removed %+v", p.Added, p.Removed)
	}
}
