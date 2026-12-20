//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

// A copy that exists but cannot be used is not a first start: the file is
// judged against the install defaults, so a hand edit and a restart do not
// apply what loosens.
func TestUnusableLastGoodCopyJudgesTheFileAgainstTheDefaults(t *testing.T) {
	spoil := map[string]func(t *testing.T, path string){
		"does not parse": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("mode = [\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"untrusted": func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o666); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, fn := range spoil {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.put(RulesFile, denyCurl)
			s := f.open()
			f.put(RulesFile, "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n")
			if held := state(t, s.Reload(context.Background()), RulesFile).Held; len(held) == 0 {
				t.Fatal("the loosening edit was not held")
			}
			fn(t, filepath.Join(f.paths.State, LastGoodDir, RulesFile))

			snap := f.open().Current()
			for _, r := range snap.Local().Rules {
				if r.Action == rules.ActionAllow {
					t.Fatal("after a restart over a spoiled copy the allow is in force")
				}
			}
			st := state(t, snap, RulesFile)
			if len(st.Held) == 0 || !problemsHave(st, "last good copy not used") {
				t.Fatalf("state %+v; want the allow held and the copy named", st)
			}
		})
	}
}

// With the copy unusable the earlier state is unknown: the base is the
// strictest one, so a spoiled copy and a hand edit cannot loosen the mode of
// a silent-deny machine.
func TestSpoiledCopyOnASilentDenyMachineDoesNotLoosenTheMode(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "mode = \"silent-deny\"\n")
	f.open()
	if err := os.WriteFile(filepath.Join(f.paths.State, LastGoodDir, RulesFile), []byte("mode = [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.put(RulesFile, "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")

	snap := f.open().Current()
	if snap.Mode() == rules.ModeSilentAllow {
		t.Fatal("the mode loosened to silent-allow without a person")
	}
	if got := snap.Local().Rules; len(got) != 1 || got[0].Action != rules.ActionDeny {
		t.Fatalf("rules in force %+v; the deny tightens and applies", got)
	}
	st := state(t, snap, RulesFile)
	if len(st.Held) == 0 || !strings.Contains(st.Import, "zoyya import") || !problemsHave(st, "strictest") {
		t.Fatalf("state %+v; want the mode held, the command to run and the reason", st)
	}
}

func TestSpoiledSettingsCopyStartsFromTheStrictestSettings(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "retention = \"60d\"\n")
	f.open()
	if err := os.Chmod(filepath.Join(f.paths.State, LastGoodDir, SettingsFile), 0o666); err != nil {
		t.Fatal(err)
	}
	snap := f.open().Current()
	for _, k := range []string{"allow-platform", "allow-installed", "allow-dns", "allow-localhost",
		"allow-simulators", "agent-read", "show-other-users"} {
		if v, _ := snap.Settings().Get(k); v.Text != "off" {
			t.Errorf("%s is %q; want off while the earlier state is unknown", k, v.Text)
		}
	}
	if v, _ := snap.Settings().Get("retention"); v.Text != "60d" {
		t.Errorf("retention %q; a longer one tightens and applies", v.Text)
	}
	if st := state(t, snap, SettingsFile); len(st.Held) == 0 || st.Import == "" {
		t.Fatalf("state %+v", st)
	}
}

// clock is a time source the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const blockAllCurl = "mode = \"block-all\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n"

func TestHandEditToBlockAllRollsBackWhenNotConfirmed(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)

	snap := s.Reload(context.Background())
	to, deadline, pending := snap.Rollback()
	if snap.Mode() != rules.ModeBlockAll || !pending || to != rules.ModeSilentDeny || !deadline.Equal(c.now().Add(RollbackAfter)) {
		t.Fatalf("mode %s, rollback to %q at %v pending %v", snap.Mode(), to, deadline, pending)
	}
	// While it waits, the copy kept is the mode to go back to, so a crash
	// does not leave block-all confirmed.
	b, err := os.ReadFile(filepath.Join(f.paths.State, LastGoodDir, RulesFile))
	if err != nil || !strings.Contains(string(b), "silent-deny") {
		t.Fatalf("last good copy %q %v", b, err)
	}

	c.add(RollbackAfter + time.Second)
	snap = s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s after the deadline; want silent-deny back", snap.Mode())
	}
	if _, _, pending := snap.Rollback(); pending {
		t.Fatal("the rollback still waits after it ran")
	}
	st := state(t, snap, RulesFile)
	if !problemsHave(st, "ROLLBACK_TIMEOUT") || len(st.Held) != 1 || !strings.Contains(st.Held[0], "block-all") {
		t.Fatalf("state %+v", st)
	}
}

func TestConfirmedBlockAllStays(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)
	s.Reload(context.Background())
	if err := s.ConfirmMode(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.add(time.Hour)
	snap := s.Reload(context.Background())
	if _, _, pending := snap.Rollback(); snap.Mode() != rules.ModeBlockAll || pending {
		t.Fatalf("mode %s pending %v after the confirmation", snap.Mode(), pending)
	}
	if err := s.ConfirmMode(context.Background()); err == nil {
		t.Fatal("a confirmation with nothing waiting was taken")
	}
}

func TestRestartDuringTheRollbackWindowWaitsAgain(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)
	s.Reload(context.Background())

	snap := f.open(func(o *Options) { o.now = c.now }).Current()
	if to, _, pending := snap.Rollback(); snap.Mode() != rules.ModeBlockAll || !pending || to != rules.ModeSilentDeny {
		t.Fatalf("after a restart: mode %s, rollback to %q pending %v", snap.Mode(), to, pending)
	}
}

// A rule write in the window that keeps block-all does not confirm it: only
// ConfirmMode, or a write that itself sets another mode, ends the wait.
func TestARuleWriteInTheRollbackWindowDoesNotEndIt(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)
	s.Reload(context.Background())

	more := mustParse(t, blockAllCurl+"\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	snap, err := s.WriteRules(context.Background(), more, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, pending := snap.Rollback(); !pending {
		t.Fatal("a rule write ended the wait for the confirmation")
	}
	c.add(RollbackAfter + time.Second)
	if snap := s.Reload(context.Background()); snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s after the deadline; want silent-deny back", snap.Mode())
	}
}

func TestAWriteThatSetsTheModeEndsTheWait(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	c := &clock{t: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
	s := f.open(func(o *Options) { o.now = c.now })
	f.put(RulesFile, blockAllCurl)
	s.Reload(context.Background())

	snap, err := s.WriteRules(context.Background(), mustParse(t, "mode = \"ask\"\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, pending := snap.Rollback(); pending || snap.Mode() != rules.ModeAsk {
		t.Fatalf("mode %s pending %v; the write set the mode", snap.Mode(), pending)
	}
}

// blockingManaged blocks in Managed until its context ends or it is released.
type blockingManaged struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingManaged) Managed(ctx context.Context) (Managed, error) {
	b.once.Do(func() { close(b.entered) })
	select {
	case <-ctx.Done():
		return Managed{}, ctx.Err()
	case <-b.release:
		return Managed{}, nil
	}
}

func TestASlowManagedPolicyBlocksNoWrite(t *testing.T) {
	f := newFixture(t)
	src := &blockingManaged{entered: make(chan struct{}), release: make(chan struct{})}
	close(src.release) // New gets its answer at once
	s := f.open(func(o *Options) { o.Managed = src })
	src.release = make(chan struct{})
	src.entered, src.once = make(chan struct{}), sync.Once{}

	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		s.Reload(context.Background())
	}()
	<-src.entered
	wrote := make(chan error, 1)
	go func() {
		_, err := s.WriteRules(context.Background(), mustParse(t, denyCurl), "")
		wrote <- err
	}()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write waited for the managed policy")
	}
	close(src.release)
	<-reloaded
}

func TestAManagedPolicyThatDoesNotAnswerTimesOut(t *testing.T) {
	f := newFixture(t)
	src := &blockingManaged{entered: make(chan struct{}), release: make(chan struct{})}
	start := time.Now()
	s := f.open(func(o *Options) { o.Managed = src; o.managedTimeout = 50 * time.Millisecond })
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("New waited %v", d)
	}
	if st := state(t, s.Current(), ManagedName); st.From != FromKept || !problemsHave(st, "deadline") {
		t.Fatalf("state %+v", st)
	}
}

func TestStateFolderIsOwnerOnly(t *testing.T) {
	t.Run("made", func(t *testing.T) {
		f := newFixture(t)
		f.open()
		if fi, err := os.Stat(f.paths.State); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("state folder %v %v; want 0700", fi.Mode(), err)
		}
	})
	t.Run("an existing 0755 folder is narrowed", func(t *testing.T) {
		f := newFixture(t)
		if err := os.Mkdir(f.paths.State, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f.paths.State, 0o755); err != nil {
			t.Fatal(err)
		}
		f.open()
		if fi, err := os.Stat(f.paths.State); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("state folder %v %v; want 0700", fi.Mode(), err)
		}
	})
	t.Run("a narrower config folder is not widened", func(t *testing.T) {
		f := newFixture(t)
		if err := os.Mkdir(f.paths.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := f.open().WriteRules(context.Background(), mustParse(t, denyCurl), ""); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(f.paths.Dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("config folder %v %v; want 0700 kept", fi.Mode(), err)
		}
	})
}

func TestChmodOfANewFolderRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "new")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := chmodDir(root, "new", 0o755); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err %v; want the link refused", err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the link's target changed: %v %v", fi.Mode(), err)
	}
}
