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

// The modes that hold back are built, and so are the switches of the fail
// allow list: neither is Coming soon any more. ask still is.
func TestTheStrictModesAndTheirSwitchesAreInForce(t *testing.T) {
	for _, m := range []rules.Mode{rules.ModeSilentDeny, rules.ModeBlockAll} {
		if r := ModeRelease(m); r != "" {
			t.Errorf("mode %s: release %q; want built", m, r)
		}
		if got := ModeInForce(m); got != m {
			t.Errorf("mode %s in force as %s", m, got)
		}
	}
	if ModeRelease(rules.ModeAsk) == "" || ModeInForce(rules.ModeAsk) != rules.ModeSilentAllow {
		t.Error("ask is built; want it Coming soon, with silent-allow in force")
	}
	for _, k := range []string{"allow-dns", "allow-localhost"} {
		if !KeyInForce(k) {
			t.Errorf("%s is not in force", k)
		}
	}
}

// setMode plans and applies `config set mode <m>` against what is in force.
func setMode(t *testing.T, s *Store, m string) (SettingChange, *Snapshot) {
	t.Helper()
	ch, err := PlanChange(s.Current(), "mode", m)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.ApplyChange(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	return ch, snap
}

// `config set mode block-all` waits 60 seconds for its confirmation, as a
// hand edit does; meanwhile the fail action is the one of the mode that
// comes back, and the copy kept is that mode, so a crash does not confirm.
func TestSetModeBlockAllWaitsForItsConfirmation(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })

	ch, snap := setMode(t, s, "block-all")
	if ch.Confirm {
		t.Fatal("the first set of block-all is planned as its confirmation")
	}
	to, deadline, pending := snap.Rollback()
	if snap.Mode() != rules.ModeBlockAll || !pending || to != rules.ModeSilentDeny || !deadline.Equal(c.now().Add(RollbackAfter)) {
		t.Fatalf("mode %s, rollback to %q at %v pending %v", snap.Mode(), to, deadline, pending)
	}
	if fm := snap.FailMode(); fm != rules.ModeSilentDeny {
		t.Fatalf("fail mode %s while block-all waits; want the mode that comes back", fm)
	}
	b, err := os.ReadFile(filepath.Join(f.paths.State, LastGoodDir, RulesFile))
	if err != nil || !strings.Contains(string(b), "silent-deny") {
		t.Fatalf("last good copy %q %v", b, err)
	}
}

// Without a confirmation the mode before comes back at the deadline, with
// ROLLBACK_TIMEOUT in the file's state and an audit row by the daemon.
func TestAnUnconfirmedSetOfBlockAllRollsBack(t *testing.T) {
	f := newFixture(t)
	c := &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	setMode(t, s, "block-all")
	f.log.take()

	c.add(RollbackAfter - time.Second)
	if snap := s.Reload(context.Background()); snap.Mode() != rules.ModeBlockAll {
		t.Fatalf("mode %s before the deadline; want block-all", snap.Mode())
	}
	c.add(2 * time.Second)
	snap := s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentAllow || snap.FailMode() != rules.ModeSilentAllow {
		t.Fatalf("mode %s, fail mode %s after the deadline; want silent-allow back", snap.Mode(), snap.FailMode())
	}
	if !problemsHave(state(t, snap, RulesFile), "ROLLBACK_TIMEOUT") {
		t.Fatalf("state %+v", state(t, snap, RulesFile))
	}
	got := f.log.take()
	if len(got) != 1 || got[0].By != ByDaemon || got[0].Command != CommandRollback {
		t.Fatalf("audit %+v; want one rollback row by the daemon", got)
	}
}

// Setting block-all again while it waits is its confirmation: it stays.
func TestSettingBlockAllAgainConfirmsIt(t *testing.T) {
	f := newFixture(t)
	c := &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	setMode(t, s, "block-all")

	ch, snap := setMode(t, s, "block-all")
	if !ch.Confirm || ch.Same || !ch.Loosens {
		t.Fatalf("plan %+v; want a confirmation at person tier", ch)
	}
	if _, _, pending := snap.Rollback(); pending || snap.Mode() != rules.ModeBlockAll || snap.FailMode() != rules.ModeBlockAll {
		t.Fatalf("mode %s pending %v after the confirmation", snap.Mode(), pending)
	}
	c.add(time.Hour)
	if snap := s.Reload(context.Background()); snap.Mode() != rules.ModeBlockAll {
		t.Fatalf("mode %s an hour after the confirmation", snap.Mode())
	}
	// Once confirmed, the same set again is no change.
	if ch, err := PlanChange(s.Current(), "mode", "block-all"); err != nil || !ch.Same || ch.Confirm {
		t.Fatalf("plan %+v %v; want no change", ch, err)
	}
}

// zoyyad that crashes, or restarts, while block-all waits starts the wait
// again, and rolls back 60 seconds after its start.
func TestACrashWhileBlockAllWaitsWaitsAgain(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	setMode(t, s, "block-all")

	c.add(30 * time.Second)
	again := f.open(func(o *Options) { o.now = c.now })
	snap := again.Current()
	if to, deadline, pending := snap.Rollback(); !pending || to != rules.ModeSilentDeny || !deadline.Equal(c.now().Add(RollbackAfter)) {
		t.Fatalf("after a restart: rollback to %q at %v pending %v", to, deadline, pending)
	}
	c.add(RollbackAfter + time.Second)
	if snap := again.Reload(context.Background()); snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s after the deadline; want silent-deny back", snap.Mode())
	}
}

// A set of another mode while block-all waits ends the wait with that mode:
// the way back by command, before the timer.
func TestSettingAnotherModeEndsTheWait(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	setMode(t, s, "block-all")
	ch, snap := setMode(t, s, "silent-allow")
	if ch.Confirm || !ch.Loosens {
		t.Fatalf("plan %+v", ch)
	}
	if _, _, pending := snap.Rollback(); pending || snap.Mode() != rules.ModeSilentAllow {
		t.Fatalf("mode %s pending %v", snap.Mode(), pending)
	}
}

// A block-all that a command wrote and that rolled back writes the mode
// before back into rules.toml, after its audit row: nothing is left held,
// so the next `config set` is not refused for a hand edit nobody made.
func TestARolledBackSetLeavesTheFileWithTheModeBefore(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	setMode(t, s, "block-all")
	c.add(RollbackAfter + time.Second)
	snap := s.Reload(context.Background())
	st := state(t, snap, RulesFile)
	if snap.Mode() != rules.ModeSilentDeny || len(st.Held) != 0 || !problemsHave(st, "ROLLBACK_TIMEOUT") {
		t.Fatalf("mode %s, state %+v", snap.Mode(), st)
	}
	if got := f.read(RulesFile); !strings.Contains(got, `mode = "silent-deny"`) || !strings.Contains(got, "/usr/bin/curl") {
		t.Fatalf("rules.toml = %q", got)
	}
	if _, err := PlanChange(s.Current(), "mode", "silent-allow"); err != nil {
		t.Fatalf("a set after the rollback: %v", err)
	}
	// When the rollback's row is not written, block-all stays and the file
	// is not touched.
	setMode(t, s, "block-all")
	f.log.fail(errors.New("disk full"))
	c.add(RollbackAfter + time.Second)
	if snap := s.Reload(context.Background()); snap.Mode() != rules.ModeBlockAll || !strings.Contains(f.read(RulesFile), "block-all") {
		t.Fatalf("mode %s, file %q; want block-all kept until the row is written", snap.Mode(), f.read(RulesFile))
	}
}
