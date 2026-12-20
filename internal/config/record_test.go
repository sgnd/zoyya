//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

func TestNewRefusesAStoreWithoutARecorder(t *testing.T) {
	f := newFixture(t)
	if _, err := New(context.Background(), Options{Paths: f.paths, Owner: f.owner}); err == nil {
		t.Fatal("New took no recorder: changes no command makes would go unrecorded")
	}
}

// A hand edit gets its row, by the file, before it is in force.
func TestAHandEditIsRecordedBeforeItTakesEffect(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "mode = \"ask\"\n")
	s := f.open()
	if got := f.log.take(); len(got) != 1 || got[0].By != ByFile || got[0].Command != CommandHandEdit {
		t.Fatalf("first start recorded %+v; want the file applied as a hand edit", got)
	}
	before := s.Current()
	var inForce rules.Mode
	f.log.seen = func(Change) { inForce = s.Current().Mode() }
	f.put(RulesFile, denyCurl)
	snap := s.Reload(context.Background())
	got := f.log.take()
	if len(got) != 1 {
		t.Fatalf("recorded %+v; want one hand edit", got)
	}
	c := got[0]
	if c.By != ByFile || c.Command != CommandHandEdit || c.File != RulesFile || c.Before == c.After ||
		c.Before == "" || c.After == "" {
		t.Fatalf("change %+v", c)
	}
	if inForce != rules.ModeAsk {
		t.Fatalf("mode in force while the row was written: %s; want ask, the mode before", inForce)
	}
	if snap.Mode() != rules.ModeSilentDeny || snap.Generation() != before.Generation()+1 {
		t.Fatalf("mode %s gen %d", snap.Mode(), snap.Generation())
	}
}

// Nothing in force changed: no row, at a restart or a reload.
func TestNothingIsRecordedWhenNothingChanged(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.put(SettingsFile, "retention = \"10d\"\n")
	s := f.open()
	if got := f.log.take(); len(got) != 2 {
		t.Fatalf("first start recorded %+v; want both files", got)
	}
	s.Reload(context.Background())
	f.open()
	if got := f.log.take(); len(got) != 0 {
		t.Fatalf("recorded %+v; want nothing", got)
	}
}

// A change that tightens is in force even when its row cannot be written,
// and the file's state says so.
func TestAChangeThatTightensAppliesWhenItsRowFails(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "mode = \"ask\"\n")
	s := f.open()
	f.log.fail(errors.New("disk full"))
	f.put(RulesFile, denyCurl)
	snap := s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 1 {
		t.Fatalf("mode %s rules %d; want the tightening edit in force", snap.Mode(), len(snap.Local().Rules))
	}
	if st := state(t, snap, RulesFile); !problemsHave(st, "in force without its audit row: disk full") {
		t.Fatalf("state %+v", st)
	}
}

// A change that loosens waits for its row: what tightens of it is in force,
// the rest is held.
func TestAChangeThatLoosensWaitsForItsRow(t *testing.T) {
	f := newFixture(t)
	f.log.fail(errors.New("the log is not open"))
	f.put(RulesFile, allowCurl) // a first start: the file would apply whole
	snap := f.open().Current()
	if snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 1 ||
		snap.Local().Rules[0].Action != rules.ActionDeny {
		t.Fatalf("mode %s rules %+v; want only the parts that tighten", snap.Mode(), snap.Local().Rules)
	}
	st := state(t, snap, RulesFile)
	if len(st.Held) != 1 || !strings.Contains(st.Held[0], "allow") ||
		!problemsHave(st, "not in force, its audit row was not written: the log is not open") {
		t.Fatalf("state %+v", st)
	}
	// The next start judges against the last good copy: it must not hold
	// what was held.
	b, err := os.ReadFile(filepath.Join(f.paths.State, LastGoodDir, RulesFile))
	if err != nil || strings.Contains(string(b), "allow") || !strings.Contains(string(b), "deny") {
		t.Fatalf("last good copy %q %v; want the parts that tighten only", b, err)
	}
}

// The block-all rollback loosens: it waits for its row, and runs once the
// row is written.
func TestTheRollbackWaitsForItsRow(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)
	s.Reload(context.Background())
	f.log.take()

	f.log.fail(errors.New("disk full"))
	c.add(RollbackAfter + time.Second)
	snap := s.Reload(context.Background())
	if snap.Mode() != rules.ModeBlockAll {
		t.Fatalf("mode %s; want block-all while the rollback's row is not written", snap.Mode())
	}
	if st := state(t, snap, RulesFile); !problemsHave(st, "not in force, its audit row was not written: disk full") {
		t.Fatalf("state %+v", st)
	}

	f.log.fail(nil)
	snap = s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s; want silent-deny back once the row is written", snap.Mode())
	}
	got := f.log.take()
	if len(got) != 1 || got[0].By != ByDaemon || got[0].Command != CommandRollback || got[0].File != RulesFile {
		t.Fatalf("recorded %+v; want the daemon's rollback", got)
	}
}

// A managed policy gets its row by the daemon. One that loosens waits for
// its row; the policy in force stays meanwhile.
func TestAManagedPolicyIsRecordedAndALooserOneWaitsForItsRow(t *testing.T) {
	f := newFixture(t)
	src := &managedFake{m: Managed{
		Rules: managedSet(t, "mode = \"silent-deny\"\n\n[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n")}}
	s := f.open(func(o *Options) { o.Managed = src })
	got := f.log.take()
	if len(got) != 1 || got[0].By != ByDaemon || got[0].Command != CommandManaged || got[0].File != ManagedName {
		t.Fatalf("recorded %+v; want the daemon's managed policy", got)
	}

	f.log.fail(errors.New("disk full"))
	src.mu.Lock()
	src.m = Managed{Rules: managedSet(t, "mode = \"silent-deny\"\n")}
	src.mu.Unlock()
	snap := s.Reload(context.Background())
	if len(snap.ManagedRules().Rules) != 1 {
		t.Fatalf("managed rules %+v; want the deny kept while the row is not written", snap.ManagedRules())
	}
	if st := state(t, snap, ManagedName); !problemsHave(st, "not in force, its audit row was not written: disk full") {
		t.Fatalf("state %+v", st)
	}

	f.log.fail(nil)
	snap = s.Reload(context.Background())
	if len(snap.ManagedRules().Rules) != 0 {
		t.Fatalf("managed rules %+v; want the new policy once its row is written", snap.ManagedRules())
	}
	if got := f.log.take(); len(got) != 1 || got[0].Command != CommandManaged {
		t.Fatalf("recorded %+v", got)
	}
}
