//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

func TestFirstStartWithoutFilesRunsTheDefaults(t *testing.T) {
	snap := newFixture(t).open().Current()
	if snap.Generation() != 1 || snap.Mode() != rules.ModeSilentAllow || len(snap.Local().Rules) != 0 {
		t.Fatalf("gen %d mode %s rules %d", snap.Generation(), snap.Mode(), len(snap.Local().Rules))
	}
	if v, _ := snap.Settings().Get("retention"); v.Text != "30d" {
		t.Fatalf("retention %q", v.Text)
	}
	for _, st := range snap.Files() {
		if st.From != FromDefault || len(st.Problems) != 0 {
			t.Fatalf("state %+v", st)
		}
	}
}

func TestFirstFileAppliesWhole(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowCurl)
	f.put(SettingsFile, "allow-platform = \"on\"\n")
	snap := f.open().Current()
	if len(snap.Local().Rules) != 2 || snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("rules %+v", snap.Local())
	}
	if v, _ := snap.Settings().Get("allow-platform"); v.Text != "on" {
		t.Fatalf("allow-platform %q", v.Text)
	}
	if st := state(t, snap, RulesFile); st.From != FromFile || st.Hash != hashOf([]byte(allowCurl)) {
		t.Fatalf("state %+v", st)
	}
}

func TestWriteRulesWritesTheFileAndAWholeNewGeneration(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	set := mustParse(t, denyCurl)
	snap, err := s.WriteRules(context.Background(), set, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.read(RulesFile); got != denyCurl {
		t.Fatalf("file %q", got)
	}
	if snap.Generation() != 2 || snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 1 {
		t.Fatalf("gen %d mode %s", snap.Generation(), snap.Mode())
	}
	fi, err := os.Stat(filepath.Join(f.paths.Dir, RulesFile))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("rules.toml mode %v %v; want 0644", fi.Mode(), err)
	}
	lg := filepath.Join(f.paths.State, LastGoodDir)
	if fi, err := os.Stat(lg); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("last-good folder %v %v; want 0700", fi, err)
	}
	b, err := os.ReadFile(filepath.Join(lg, RulesFile))
	if err != nil || string(b) != denyCurl {
		t.Fatalf("last good copy %q %v", b, err)
	}
	// The daemon's own write is known by its hash: a reload changes nothing.
	if again := s.Reload(context.Background()); again.Generation() != snap.Generation() {
		t.Fatalf("a reload after the daemon's own write made generation %d", again.Generation())
	}
}

func TestWriteRefusesAStaleBase(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	base := state(t, s.Current(), RulesFile).Hash
	f.put(RulesFile, "mode = \"block-all\"\n") // moved since the plan
	_, err := s.WriteRules(context.Background(), mustParse(t, allowCurl), base)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.RuleChanged) {
		t.Fatalf("err %v; want RULE_CHANGED", err)
	}
	if got := f.read(RulesFile); got != "mode = \"block-all\"\n" {
		t.Fatalf("the refused write changed the file: %q", got)
	}
	if _, err := s.WriteRules(context.Background(), mustParse(t, allowCurl), hashOf([]byte("mode = \"block-all\"\n"))); err != nil {
		t.Fatalf("a write planned against the file as it is: %v", err)
	}
}

func TestWriteRefusesAnInvalidSet(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	bad := rules.Set{Rules: []rules.Rule{{Action: rules.ActionAllow, Host: "bad host"}}}
	_, err := s.WriteRules(context.Background(), bad, "")
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.RuleInvalid) {
		t.Fatalf("err %v; want RULE_INVALID", err)
	}
	if _, err := os.Stat(filepath.Join(f.paths.Dir, RulesFile)); !os.IsNotExist(err) {
		t.Fatalf("an invalid set was written: %v", err)
	}
}

func TestTornWriteLeavesTheOldFileOrTheNewWhole(t *testing.T) {
	steps := []struct {
		step    string
		wantNew bool // the rename happened: the new file is in place
	}{
		{stepCreate, false}, {stepWrite, false}, {stepSync, false}, {stepRename, false}, {stepSyncDir, true},
	}
	for _, c := range steps {
		t.Run(c.step, func(t *testing.T) {
			f := newFixture(t)
			f.put(RulesFile, denyCurl)
			s := f.open()
			before := s.Current()
			boom := errors.New("power cut")
			s.fault = func(step string) error {
				if step == c.step {
					return boom
				}
				return nil
			}
			snap, err := s.WriteRules(context.Background(), mustParse(t, allowCurl), "")
			got := f.read(RulesFile)
			if c.wantNew {
				if err != nil || got != allowCurl || len(snap.Local().Rules) != 2 {
					t.Fatalf("after the rename: err %v file %q", err, got)
				}
				if !problemsHave(state(t, snap, RulesFile), "not flushed") {
					t.Fatalf("the missing flush is not reported: %+v", state(t, snap, RulesFile))
				}
			} else {
				if !errors.Is(err, boom) || got != denyCurl {
					t.Fatalf("err %v file %q; want the old file whole", err, got)
				}
				if s.Current() != before {
					t.Fatal("a failed write swapped the snapshot")
				}
			}
			entries, err := os.ReadDir(f.paths.Dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.Contains(e.Name(), ".tmp-") {
					t.Fatalf("temporary file %s left behind", e.Name())
				}
			}
		})
	}
}

func TestCrashLeftoverTemporaryFileIsIgnored(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	// What a crash between write and rename leaves: half a file under the
	// temporary name.
	f.put("."+RulesFile+".tmp-0123456789abcdef", allowCurl[:len(allowCurl)/2])
	snap := f.open().Current()
	if got := mustMarshal(t, snap.Local()); got != denyCurl {
		t.Fatalf("in force %q; want the whole old file", got)
	}
}

func TestInvalidFileKeepsTheLastGoodSet(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	before := s.Current()
	f.put(RulesFile, "[[rule]]\naction = \"maybe\"\n")
	snap := s.Reload(context.Background())
	if got := mustMarshal(t, snap.Local()); got != denyCurl {
		t.Fatalf("in force %q; want the last good set", got)
	}
	st := state(t, snap, RulesFile)
	if st.From != FromKept || !problemsHave(st, "action") {
		t.Fatalf("state %+v; want kept with the fault named", st)
	}
	if snap.Generation() != before.Generation()+1 {
		t.Fatalf("generation %d; the problem must show in a new one", snap.Generation())
	}
	if len(snap.Matcher().Ordered()) != 1 {
		t.Fatal("the matcher of the new generation does not hold the last good set")
	}
}

func TestInvalidFileAtStartRunsTheLastGoodCopy(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.open() // keeps the last good copy
	f.put(RulesFile, "mode = 7\n")
	snap := f.open().Current()
	if got := mustMarshal(t, snap.Local()); got != denyCurl {
		t.Fatalf("in force %q; want the last good copy", got)
	}
	if st := state(t, snap, RulesFile); st.From != FromLastGood || !problemsHave(st, "mode") {
		t.Fatalf("state %+v", st)
	}
}

func TestUntrustedLastGoodCopyIsNotUsed(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.open()
	if err := os.Chmod(filepath.Join(f.paths.State, LastGoodDir, RulesFile), 0o666); err != nil {
		t.Fatal(err)
	}
	f.put(RulesFile, "mode = 7\n")
	snap := f.open().Current()
	st := state(t, snap, RulesFile)
	// The earlier state is unknown and the file is invalid: the strictest set.
	if st.From != FromStrict || !problemsHave(st, "last good copy not used") {
		t.Fatalf("state %+v", st)
	}
}

// A deleted last good copy looks like a first start. When the state folder
// shows zoyyad ran before, a missing copy is judged as one that cannot be
// used: the strictest set is the base, and what the file loosens waits for
// `zoyya import`.
func TestMissingCopyAfterAnEarlierRunTakesTheStrictestBase(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.open()
	if err := os.RemoveAll(filepath.Join(f.paths.State, LastGoodDir)); err != nil {
		t.Fatal(err)
	}
	f.put(RulesFile, "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n")
	snap := f.open(func(o *Options) { o.RanBefore = true }).Current()
	st := state(t, snap, RulesFile)
	// The file is valid, so it is in force in the parts that tighten (none
	// here) and the rest is held.
	if st.From != FromFile || !problemsHave(st, "zoyyad ran here before") || len(st.Held) != 2 || st.Import == "" {
		t.Fatalf("state %+v; want the strictest base with the loosening parts held", st)
	}
	if snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 0 {
		t.Fatalf("mode %s rules %+v; want silent-deny and no allow rule", snap.Mode(), snap.Local().Rules)
	}
}

// Without that sign a missing copy is a first start: the file applies whole.
func TestMissingCopyOnAFirstStartAppliesTheFile(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n")
	snap := f.open().Current()
	if st := state(t, snap, RulesFile); st.From != FromFile || len(st.Held) != 0 {
		t.Fatalf("state %+v; want the file applied whole", st)
	}
	if snap.Mode() != rules.ModeSilentAllow || len(snap.Local().Rules) != 1 {
		t.Fatalf("mode %s rules %+v; want the file's", snap.Mode(), snap.Local().Rules)
	}
}

func TestHandEditThatTightensApplies(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowCurl)
	s := f.open()
	f.put(RulesFile, "mode = \"block-all\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	snap := s.Reload(context.Background())
	st := state(t, snap, RulesFile)
	if len(st.Held) != 0 || snap.Mode() != rules.ModeBlockAll || len(snap.Local().Rules) != 2 {
		t.Fatalf("held %v mode %s rules %+v", st.Held, snap.Mode(), snap.Local().Rules)
	}
}

func TestHandEditThatLoosensIsHeld(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	// Loosens three ways (an allow added, the deny removed, the mode
	// loosened) and tightens one (a deny added).
	f.put(RulesFile, "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	snap := s.Reload(context.Background())
	st := state(t, snap, RulesFile)
	if len(st.Held) != 3 {
		t.Fatalf("held %v; want the allow, the removed deny and the mode", st.Held)
	}
	if snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s; the looser mode must wait", snap.Mode())
	}
	var programs []string
	for _, r := range snap.Local().Rules {
		if r.Action != rules.ActionDeny {
			t.Fatalf("a %s rule applied from a hand edit", r.Action)
		}
		programs = append(programs, r.Program)
	}
	if strings.Join(programs, ",") != "/usr/bin/nc,/usr/bin/curl" {
		t.Fatalf("denies in force %v; want the new one and the kept one", programs)
	}
	// The held parts survive a restart: the copy kept is what was in force.
	restart := f.open().Current()
	if restart.Mode() != rules.ModeSilentDeny || len(state(t, restart, RulesFile).Held) != 3 {
		t.Fatalf("after a restart: mode %s held %v", restart.Mode(), state(t, restart, RulesFile).Held)
	}
}

func TestHandEditOfSettingsThatLoosensIsHeld(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "agent-read = \"off\"\n")
	s := f.open()
	f.put(SettingsFile, "agent-read = \"on\"\nshow-other-users = \"on\"\nretention = \"60d\"\nallow-dns = \"off\"\n")
	snap := s.Reload(context.Background())
	got := map[string]string{}
	for _, k := range []string{"agent-read", "show-other-users", "retention", "allow-dns"} {
		v, _ := snap.Settings().Get(k)
		got[k] = v.Text
	}
	want := map[string]string{"agent-read": "off", "show-other-users": "off", "retention": "60d", "allow-dns": "off"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("in force %v; want %v", got, want)
	}
	if held := state(t, snap, SettingsFile).Held; len(held) != 2 {
		t.Fatalf("held %v", held)
	}
}

func TestDeletedRulesFileIsAHandEdit(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	if err := os.Remove(filepath.Join(f.paths.Dir, RulesFile)); err != nil {
		t.Fatal(err)
	}
	snap := s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 1 {
		t.Fatalf("removing the file loosened the rules: mode %s", snap.Mode())
	}
}

func TestHostileTOMLIsRefusedOrBounded(t *testing.T) {
	cases := []struct {
		name, file, content, why string
	}{
		{"rules deep nesting", RulesFile, "x = " + strings.Repeat("[", 200000), "nest"},
		{"rules huge string", RulesFile, "[[rule]]\naction = \"deny\"\nnote = \"" + strings.Repeat("a", 3<<20) + "\"\n", "longer than"},
		{"rules duplicate key", RulesFile, "mode = \"ask\"\nmode = \"block-all\"\n", "already been defined"},
		{"rules duplicate table key", RulesFile, "[[rule]]\naction = \"deny\"\naction = \"allow\"\n", "already been defined"},
		{"settings deep nesting", SettingsFile, "profile = " + strings.Repeat("[", MaxSettingsBytes-20), "nest"},
		// Without the guard this took the TOML library 4 minutes. The guard
		// stops it at the key path, before the nesting.
		{"settings deep inline tables", SettingsFile, "profile = " + strings.Repeat("{a=", 10000) + "1" + strings.Repeat("}", 10000), "more than 8 parts"},
		{"settings key of nine parts", SettingsFile, "a.b.c.d.e.f.g.h.i = \"x\"\n", "more than 8 parts"},
		{"settings long key", SettingsFile, strings.Repeat("k", 129) + " = \"x\"\n", "longer than 128 bytes"},
		{"settings huge string", SettingsFile, "dns.resolver = \"" + strings.Repeat("a", 60000) + "\"\n", "1 to 255 bytes"},
		{"settings huge list", SettingsFile, "dns.except = [" + strings.Repeat("\"a.b\",", 1000) + "]\n", "more than 256"},
		{"settings duplicate key", SettingsFile, "agent-read = \"off\"\nagent-read = \"on\"\n", "already been defined"},
		{"settings wrong type", SettingsFile, "agent-read = true\n", "text in quotes"},
		{"settings unknown key", SettingsFile, "agent-reads = \"on\"\n", "unknown key"},
		{"settings format 1 key", SettingsFile, "format = 1\n", "no format key"},
		{"not UTF-8", SettingsFile, "profile = \"\xff\"\n", "UTF-8"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.put(RulesFile, denyCurl)
			f.put(SettingsFile, "agent-read = \"off\"\n")
			s := f.open()
			f.put(c.file, c.content)
			start := time.Now()
			snap := s.Reload(context.Background())
			// The bound is 2 s without the race detector and 20 s with it
			// (slowFactor). `make gate` and CI run only `go test -race`, so
			// the bound every gate run checks is 20 s; it still catches the
			// 4 minutes of the unguarded nesting above.
			if d := time.Since(start); d > 2*time.Second*slowFactor {
				t.Fatalf("the reload took %v", d)
			}
			st := state(t, snap, c.file)
			if st.From != FromKept || len(st.Problems) == 0 || !problemsHave(st, c.why) {
				t.Fatalf("state %+v; want kept with a problem naming %q", st, c.why)
			}
			if got := mustMarshal(t, snap.Local()); got != denyCurl {
				t.Fatalf("rules in force %q", got)
			}
			if v, _ := snap.Settings().Get("agent-read"); v.Text != "off" {
				t.Fatalf("agent-read %q", v.Text)
			}
		})
	}
}

func TestConcurrentReloadAndReadSeeWholeGenerations(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	// Generation k holds k+1 deny rules, each with the note "k".
	setOf := func(k int) rules.Set {
		set := rules.Set{Mode: rules.ModeSilentDeny}
		for i := 0; i <= k; i++ {
			set.Rules = append(set.Rules, rules.Rule{Program: fmt.Sprintf("/bin/p%d", i), Action: rules.ActionDeny, Note: fmt.Sprint(k)})
		}
		return set
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last uint64
			for ctx.Err() == nil {
				snap := s.Current()
				if snap.Generation() < last {
					errs <- fmt.Errorf("generation went back from %d to %d", last, snap.Generation())
					return
				}
				last = snap.Generation()
				local := snap.Local()
				if len(local.Rules) == 0 {
					continue
				}
				note := local.Rules[0].Note
				for _, r := range local.Rules {
					if r.Note != note {
						errs <- fmt.Errorf("generation %d mixes notes %q and %q", snap.Generation(), note, r.Note)
						return
					}
				}
				if fmt.Sprint(len(local.Rules)-1) != note || len(snap.Matcher().Ordered()) != len(local.Rules) {
					errs <- fmt.Errorf("generation %d: %d rules, note %q, matcher %d", snap.Generation(), len(local.Rules), note, len(snap.Matcher().Ordered()))
					return
				}
				if st, _ := snap.File(RulesFile); st.Hash != hashOf([]byte(mustMarshalNoT(local))) {
					errs <- fmt.Errorf("generation %d: the hash is not the one of its rules", snap.Generation())
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			s.Reload(ctx)
		}
	}()
	for k := 0; k < 40; k++ {
		if _, err := s.WriteRules(context.Background(), setOf(k), ""); err != nil {
			t.Error(err)
			break
		}
	}
	cancel()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func mustMarshalNoT(s rules.Set) string {
	b, _ := rules.Marshal(s)
	return string(b)
}

func TestRunNoticesAHandEditAndStopsWithoutLeaking(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	wake := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, 10*time.Millisecond, wake)
	}()
	f.put(RulesFile, "mode = \"block-all\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n")
	deadline := time.Now().Add(5 * time.Second)
	for s.Current().Mode() != rules.ModeBlockAll {
		if time.Now().After(deadline) {
			t.Fatal("the poll did not pick up the hand edit")
		}
		time.Sleep(5 * time.Millisecond)
	}
	gen := s.Current().Generation()
	f.put(RulesFile, denyCurl+"\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	wake <- os.Interrupt
	for s.Current().Generation() == gen {
		if time.Now().After(deadline) {
			t.Fatal("the wake did not reload")
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after Run returned; %d before", runtime.NumGoroutine(), before)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// managedFake is a managed source for the seam tests.
type managedFake struct {
	mu  sync.Mutex
	m   Managed
	err error
}

func (f *managedFake) Managed(context.Context) (Managed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m, f.err
}

func managedSet(t *testing.T, s string) rules.Set {
	t.Helper()
	set, err := rules.ParseAs([]byte(s), rules.OriginManaged)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestManagedTierSeam(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "mode = \"ask\"\n")
	f.put(SettingsFile, "agent-read = \"on\"\nretention = \"10d\"\n")
	src := &managedFake{m: Managed{
		Rules:    managedSet(t, "mode = \"silent-deny\"\n\n[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n"),
		Settings: map[string]Value{"agent-read": {Text: "off"}, "ask-scope": {Text: "host"}},
	}}
	s := f.open(func(o *Options) { o.Managed = src })
	snap := s.Current()

	if snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s; the stricter of ask and silent-deny is silent-deny", snap.Mode())
	}
	if len(snap.ManagedRules().Rules) != 1 || len(snap.Matcher().Ordered()) != 1 {
		t.Fatalf("managed rules %+v", snap.ManagedRules())
	}
	settings := snap.Settings()
	if v, _ := settings.Get("agent-read"); v.Text != "off" || !settings.Locked("agent-read") {
		t.Fatalf("agent-read %q locked %v", v.Text, settings.Locked("agent-read"))
	}

	t.Run("a managed rule is not written locally", func(t *testing.T) {
		_, err := s.WriteRules(context.Background(), snap.ManagedRules(), "")
		if !errors.Is(err, ErrManagedLocked) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("a locked setting cannot change", func(t *testing.T) {
		// Neither the managed value (host) nor the local one (the default, domain).
		next, err := settings.With("ask-scope", Value{Text: "port"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.WriteSettings(context.Background(), next, ""); !errors.Is(err, ErrManagedLocked) {
			t.Fatalf("err %v", err)
		}
		if got := f.read(SettingsFile); got != "agent-read = \"on\"\nretention = \"10d\"\n" {
			t.Fatalf("the refused write changed config.toml: %q", got)
		}
	})
	t.Run("other settings still change, and the managed value is not written", func(t *testing.T) {
		next, err := settings.With("retention", Value{Text: "20d"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.WriteSettings(context.Background(), next, ""); err != nil {
			t.Fatal(err)
		}
		if got := f.read(SettingsFile); got != "agent-read = \"on\"\nretention = \"20d\"\n" {
			t.Fatalf("config.toml %q", got)
		}
	})
	t.Run("a failing policy keeps the one in force", func(t *testing.T) {
		src.mu.Lock()
		src.m, src.err = Managed{}, errors.New("offline")
		src.mu.Unlock()
		snap := s.Reload(context.Background())
		if len(snap.ManagedRules().Rules) != 1 || snap.Mode() != rules.ModeSilentDeny {
			t.Fatal("the managed policy failed open")
		}
		if st := state(t, snap, ManagedName); st.From != FromKept || !problemsHave(st, "offline") {
			t.Fatalf("state %+v", st)
		}
	})
	t.Run("a policy with a local rule is refused", func(t *testing.T) {
		src.mu.Lock()
		src.m, src.err = Managed{Rules: mustParse(t, "[[rule]]\naction = \"allow\"\n")}, nil
		src.mu.Unlock()
		snap := s.Reload(context.Background())
		if r := snap.ManagedRules().Rules; len(r) != 1 || r[0].Action != rules.ActionDeny {
			t.Fatalf("managed rules %+v", r)
		}
	})
}

func TestSnapshotAccessorsReturnCopies(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.put(SettingsFile, "dns.except = [\"corp.example\"]\n")
	snap := f.open().Current()
	local := snap.Local()
	local.Rules[0].Action = rules.ActionAllow
	v, _ := snap.Settings().Get("dns.except")
	v.List[0] = "evil.example"
	files := snap.Files()
	files[0].Problems = append(files[0].Problems, "x")
	if snap.Local().Rules[0].Action != rules.ActionDeny {
		t.Fatal("a caller changed the rules of a snapshot")
	}
	if v, _ := snap.Settings().Get("dns.except"); v.List[0] != "corp.example" {
		t.Fatal("a caller changed the settings of a snapshot")
	}
	if len(snap.Files()[0].Problems) != 0 {
		t.Fatal("a caller changed the file states of a snapshot")
	}
}

func TestShowListsEverySetting(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.put(SettingsFile, "retention = \"7d\"\n")
	d := f.open().Current().Show()
	if len(d.Settings) != len(keys)+1 || d.Settings[0].Key != "mode" || d.Settings[0].Value != "silent-deny" {
		t.Fatalf("settings %+v", d.Settings)
	}
	for _, sd := range d.Settings {
		switch sd.Key {
		case "retention":
			if sd.Value != "7d" || !sd.Set {
				t.Fatalf("retention %+v", sd)
			}
		case "agent-read":
			if sd.Value != "on" || sd.Set {
				t.Fatalf("agent-read %+v", sd)
			}
		case "dns.except":
			if l, ok := sd.Value.([]string); !ok || l == nil {
				t.Fatalf("dns.except %#v; want an empty list", sd.Value)
			}
		}
	}
	if d.Generation != 1 || len(d.Files) != 2 {
		t.Fatalf("show %+v", d)
	}
}
