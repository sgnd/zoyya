//go:build linux || darwin

package config

import (
	"context"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

// swap is one call of the OnSwap hook: whether it turned the fail action
// closed, the mode in force while it ran, and the mode it put in force.
type swap struct {
	closes        bool
	during, after rules.Mode
}

// watchSwaps records each swap of s. It checks that the snapshot of the
// hook is not in force yet while the hook runs, and is once its after runs.
func watchSwaps(t *testing.T, s *Store) *[]swap {
	t.Helper()
	var got []swap
	s.OnSwap(func(prev, next *Snapshot) func() {
		got = append(got, swap{closes: ClosesFail(prev, next), during: s.Current().Mode()})
		if s.Current() == next {
			t.Error("the new snapshot was in force before the hook ran")
		}
		return func() {
			if s.Current() != next {
				t.Error("after ran before the new snapshot was in force")
			}
			got[len(got)-1].after = next.Mode()
		}
	})
	return &got
}

// closing is the one swap whose fail action turned closed, or fails.
func closing(t *testing.T, got []swap) swap {
	t.Helper()
	var c []swap
	for _, g := range got {
		if g.closes {
			c = append(c, g)
		}
	}
	if len(c) != 1 {
		t.Fatalf("swaps %+v: want exactly one that closes the fail action", got)
	}
	return c[0]
}

func noneCloses(t *testing.T, got []swap) {
	t.Helper()
	for _, g := range got {
		if g.closes {
			t.Fatalf("swap %+v closes the fail action on a way back to an open mode", g)
		}
	}
}

const allowAll = "mode = \"silent-allow\"\n"

// blockAll has no rule, so no rule id is written back into the file.
const blockAll = "mode = \"block-all\"\n"

// Into a strict mode by a write: the hook runs while the open mode is still
// in force, so zoyyad closes the queue before silent-deny is reported.
func TestAWriteIntoAStrictModeClosesBeforeItIsInForce(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowAll)
	s := f.open()
	got := watchSwaps(t, s)
	if _, err := s.WriteRules(context.Background(), mustParse(t, denyCurl), ""); err != nil {
		t.Fatal(err)
	}
	c := closing(t, *got)
	if c.during != rules.ModeSilentAllow || c.after != rules.ModeSilentDeny {
		t.Fatalf("closing swap %+v: want it to run under silent-allow and put silent-deny in force", c)
	}
}

// Into a strict mode by a hand edit of rules.toml: the same order.
func TestAHandEditIntoAStrictModeClosesBeforeItIsInForce(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowAll)
	s := f.open()
	got := watchSwaps(t, s)
	f.put(RulesFile, denyCurl)
	if snap := s.Reload(context.Background()); snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s after the hand edit", snap.Mode())
	}
	if c := closing(t, *got); c.during != rules.ModeSilentAllow {
		t.Fatalf("closing swap %+v ran under the new mode", c)
	}
}

// block-all waits for its confirmation with the fail state of the mode that
// comes back; the confirmation is what closes it.
func TestAConfirmedBlockAllClosesAtTheConfirmation(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowAll)
	s := f.open()
	got := watchSwaps(t, s)
	f.put(RulesFile, blockAll)
	s.Reload(context.Background())
	noneCloses(t, *got)
	if err := s.ConfirmMode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := closing(t, *got); c.after != rules.ModeBlockAll {
		t.Fatalf("closing swap %+v", c)
	}
}

// Way back 1: a write back to an open mode is not held for the queue.
func TestAWriteBackToAnOpenModeDoesNotClose(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	got := watchSwaps(t, s)
	snap, err := s.WriteRules(context.Background(), mustParse(t, allowAll), "")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Mode() != rules.ModeSilentAllow || len(*got) == 0 {
		t.Fatalf("mode %s, swaps %+v: the open mode did not come", snap.Mode(), *got)
	}
	noneCloses(t, *got)
}

// Way back 2: the 60 second rollback of an unconfirmed block-all brings the
// open mode back, and nothing closes on the way in or out.
func TestTheRollbackOfBlockAllDoesNotClose(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowAll)
	c := &clock{t: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	got := watchSwaps(t, s)
	f.put(RulesFile, blockAll)
	s.Reload(context.Background())
	c.add(RollbackAfter + time.Second)
	snap := s.Reload(context.Background())
	if _, _, pending := snap.Rollback(); snap.Mode() != rules.ModeSilentAllow || pending {
		t.Fatalf("mode %s pending %v after the deadline; want silent-allow back", snap.Mode(), pending)
	}
	noneCloses(t, *got)
}

// A change between two strict modes, or within one, closes nothing again:
// the queue is closed already.
func TestAChangeWithinTheStrictModesDoesNotCloseAgain(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	got := watchSwaps(t, s)
	f.put(RulesFile, blockAll)
	s.Reload(context.Background())
	if err := s.ConfirmMode(context.Background()); err != nil {
		t.Fatal(err)
	}
	noneCloses(t, *got)
}

// A hand edit into block-all whose rule has no id is written back with its
// id. That write must not put block-all in force before its confirmation
// wait starts: no snapshot of block-all without the wait, and no swap that
// closes the fail action.
func TestAHandEditToBlockAllWithANewRuleWaitsFromItsFirstSwap(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowAll)
	s := f.open()
	var bare int
	s.OnSwap(func(prev, next *Snapshot) func() {
		if _, _, pending := next.Rollback(); next.Mode() == rules.ModeBlockAll && !pending {
			bare++
		}
		if ClosesFail(prev, next) {
			t.Errorf("a swap from %s to %s closes the fail action before block-all is confirmed", prev.Mode(), next.Mode())
		}
		return nil
	})
	f.put(RulesFile, blockAllCurl)
	snap := s.Reload(context.Background())
	if _, _, pending := snap.Rollback(); snap.Mode() != rules.ModeBlockAll || !pending {
		t.Fatalf("mode %s, pending %v: want block-all waiting", snap.Mode(), pending)
	}
	if bare != 0 {
		t.Fatalf("%d swaps put block-all in force without its confirmation wait", bare)
	}
}
