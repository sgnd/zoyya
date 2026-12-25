//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// The direction of every change of a setting, written out by hand from the
// spec: what tightens is a person-free change, everything else is a person
// row. Same-value writes change nothing.
func TestPlanChangeLoosensExactlyWhenNotKnownToTighten(t *testing.T) {
	cases := []struct {
		name    string
		rules   string // rules.toml, "" for none
		config  string // config.toml, "" for none
		key     string
		value   string
		loosens bool
		same    bool
	}{
		{"mode: silent-allow to ask tightens", "", "", "mode", "ask", false, false},
		{"mode: silent-allow to silent-deny cuts the network: person", "", "", "mode", "silent-deny", true, false},
		{"mode: ask to silent-deny cuts the network: person", "mode = \"ask\"\n", "", "mode", "silent-deny", true, false},
		{"mode: silent-deny to ask loosens", "mode = \"silent-deny\"\n", "", "mode", "ask", true, false},
		{"mode: silent-deny to silent-allow loosens", "mode = \"silent-deny\"\n", "", "mode", "silent-allow", true, false},
		{"mode: block-all to silent-deny loosens", "mode = \"block-all\"\n", "", "mode", "silent-deny", true, false},
		{"mode: block-all is never a plain tightening", "", "", "mode", "block-all", true, false},
		{"mode: silent-deny to block-all needs the person too", "mode = \"silent-deny\"\n", "", "mode", "block-all", true, false},
		{"mode: the default written out is no change", "", "", "mode", "silent-allow", false, true},
		{"mode: a file without a mode runs silent-allow", "", "", "mode", "ask", false, false},

		{"allow-dns off cuts lookups: person", "", "", "allow-dns", "off", true, false},
		{"allow-localhost off cuts local connections: person", "", "", "allow-localhost", "off", true, false},
		{"allow-dns on again is no change", "", "", "allow-dns", "on", false, true},
		{"allow-platform on loosens", "", "", "allow-platform", "on", true, false},
		{"allow-localhost on after off loosens", "", "allow-localhost = \"off\"\n", "allow-localhost", "on", true, false},
		{"agent-read off tightens", "", "", "agent-read", "off", false, false},
		{"agent-read on loosens", "", "agent-read = \"off\"\n", "agent-read", "on", true, false},
		{"show-other-users on loosens", "", "", "show-other-users", "on", true, false},
		{"make-rules on has no known direction", "", "", "make-rules", "on", true, false},
		{"make-rules off after on has no known direction", "", "make-rules = \"on\"\n", "make-rules", "off", true, false},
		{"retention longer tightens", "", "", "retention", "60d", false, false},
		{"retention shorter loosens", "", "", "retention", "7d", true, false},
		{"profile has no known direction", "", "", "profile", "work", true, false},
		{"ask-scope has no known direction", "", "", "ask-scope", "host", true, false},
		{"unknown-network has no known direction", "", "", "unknown-network", "ask", true, false},
		{"dns.resolver has no known direction", "", "", "dns.resolver", "https://dns.example/dns-query", true, false},
		{"dns.except has no known direction", "", "", "dns.except", "corp.example,lan", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if c.rules != "" {
				f.put(RulesFile, c.rules)
			}
			if c.config != "" {
				f.put(SettingsFile, c.config)
			}
			s := f.open()
			ch, err := PlanChange(s.Current(), c.key, c.value)
			if err != nil {
				t.Fatal(err)
			}
			if ch.Loosens != c.loosens || ch.Same != c.same {
				t.Fatalf("loosens %v, same %v; want %v, %v", ch.Loosens, ch.Same, c.loosens, c.same)
			}
		})
	}
}

func TestPlanChangeRefusesUnknownKeysAndBadValues(t *testing.T) {
	cases := []struct{ key, value string }{
		{"nope", "on"},
		{"mode", "Ask"},
		{"mode", ""},
		{"mode", "never"},
		{"allow-dns", "yes"},
		{"ask-scope", "everything"},
		{"retention", "30"},
		{"retention", "400d"},
		{"profile", "has space"},
		{"dns.resolver", ""},
		{"dns.except", "bad host!"},
	}
	s := newFixture(t).open()
	for _, c := range cases {
		_, err := PlanChange(s.Current(), c.key, c.value)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %q: err = %v; want ErrInvalid", c.key, c.value, err)
		}
	}
}

func TestPlanChangeTakesAnEmptyValueForAList(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "dns.except = [\"lan\"]\n")
	s := f.open()
	ch, err := PlanChange(s.Current(), "dns.except", "")
	if err != nil {
		t.Fatal(err)
	}
	if ch.Same || len(ch.New.List) != 0 || !slices.Equal(ch.Old.List, []string{"lan"}) {
		t.Fatalf("old %v new %v same %v", ch.Old.List, ch.New.List, ch.Same)
	}
}

func TestApplyChangeWritesTheSettingAndKeepsTheRest(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "profile = \"work\"\n")
	f.put(RulesFile, "mode = \"ask\"\n")
	s := f.open()
	ch, err := PlanChange(s.Current(), "allow-dns", "off")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.ApplyChange(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.read(SettingsFile); got != "profile = \"work\"\nallow-dns = \"off\"\n" {
		t.Fatalf("config.toml = %q", got)
	}
	if got := f.read(RulesFile); got != "mode = \"ask\"\n" {
		t.Fatalf("rules.toml changed: %q", got)
	}
	if v, _ := snap.Settings().Get("allow-dns"); v.Text != "off" {
		t.Fatalf("in force: %q", v.Text)
	}
	if fs := state(t, snap, SettingsFile); fs.Hash == "" || fs.Hash == ch.Base {
		t.Fatalf("hash after = %q, before = %q", fs.Hash, ch.Base)
	}
}

func TestPlanChangeOfTheModeIsAboutRulesToml(t *testing.T) {
	s := newFixture(t).open()
	ch, err := PlanChange(s.Current(), "mode", "silent-deny")
	if err != nil {
		t.Fatal(err)
	}
	if ch.File != RulesFile {
		t.Fatalf("file = %q; want rules.toml", ch.File)
	}
	ch, err = PlanChange(s.Current(), "retention", "60d")
	if err != nil {
		t.Fatal(err)
	}
	if ch.File != SettingsFile {
		t.Fatalf("file = %q; want config.toml", ch.File)
	}
}

func TestApplyChangeMovesTheModeAndKeepsTheRules(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n")
	s := f.open()
	ch, err := PlanChange(s.Current(), "mode", "silent-deny")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.ApplyChange(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Mode() != rules.ModeSilentDeny || len(snap.Local().Rules) != 1 {
		t.Fatalf("mode %s, %d rules", snap.Mode(), len(snap.Local().Rules))
	}
	if got := f.read(RulesFile); !strings.Contains(got, `mode = "silent-deny"`) || !strings.Contains(got, `action = "deny"`) {
		t.Fatalf("rules.toml = %q", got)
	}
	if f.exists(SettingsFile) {
		t.Fatal("config.toml was written for a change of mode")
	}
}

func (f *fixture) exists(name string) bool {
	_, err := os.Lstat(filepath.Join(f.paths.Dir, name))
	return err == nil
}

// A write is planned against one state of the file. When the file moved
// since, it is refused and nothing is written.
func TestApplyChangeRefusesWhenTheFileMovedSince(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "profile = \"work\"\n")
	s := f.open()
	ch, err := PlanChange(s.Current(), "retention", "60d")
	if err != nil {
		t.Fatal(err)
	}
	f.put(SettingsFile, "profile = \"work\"\nretention = \"90d\"\n")
	_, err = s.ApplyChange(context.Background(), ch)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.RuleChanged) {
		t.Fatalf("err = %v; want RULE_CHANGED", err)
	}
	if got := f.read(SettingsFile); got != "profile = \"work\"\nretention = \"90d\"\n" {
		t.Fatalf("config.toml = %q; the refused write changed it", got)
	}
}

func TestApplyChangeOfTheSameValueWritesNothing(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	ch, err := PlanChange(s.Current(), "allow-dns", "on")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyChange(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	if f.exists(SettingsFile) {
		t.Fatal("a change to the value in force made config.toml")
	}
}

func TestPlanChangeRefusesAKeyTheManagedPolicySets(t *testing.T) {
	f := newFixture(t)
	m := managedSetting{"retention": {Text: "90d"}}
	s := f.open(func(o *Options) { o.Managed = m })
	_, err := PlanChange(s.Current(), "retention", "120d")
	if !errors.Is(err, ErrManagedLocked) {
		t.Fatalf("err = %v; want ErrManagedLocked", err)
	}
}

type managedSetting map[string]Value

func (m managedSetting) Managed(context.Context) (Managed, error) {
	return Managed{Settings: m}, nil
}

// The help of a key lists every value it takes, with a plain line each. It
// covers mode and every key of config.toml, and it agrees with what the
// store accepts.
func TestHelpCoversModeAndEveryKey(t *testing.T) {
	want := []string{"mode", "profile", "ask-scope", "allow-platform", "allow-installed", "allow-dns", "allow-localhost",
		"allow-simulators", "make-rules", "unknown-network", "show-other-users", "agent-read", "retention",
		"dns.resolver", "dns.fallback", "dns.except"}
	got := HelpKeys()
	if !slices.Equal(got, want) {
		t.Fatalf("keys %v; want %v", got, want)
	}
	s := newFixture(t).open()
	for _, k := range want {
		h, ok := Help(k)
		if !ok || h.About == "" || len(h.Choices) == 0 {
			t.Errorf("%s: help %+v", k, h)
			continue
		}
		for _, c := range h.Choices {
			if c.Value == "" || c.Meaning == "" {
				t.Errorf("%s: choice %+v has no value or no meaning", k, c)
			}
		}
		// Every value the help names as a literal is accepted by the store.
		if h.Enumerated {
			for _, c := range h.Choices {
				if _, err := PlanChange(s.Current(), k, c.Value); err != nil {
					t.Errorf("%s %q: %v", k, c.Value, err)
				}
			}
		}
	}
	if _, ok := Help("nope"); ok {
		t.Error("help for a key that does not exist")
	}
	if h, _ := Help("mode"); h.Default != "silent-allow" || len(h.Choices) != 4 {
		t.Errorf("mode help %+v", h)
	}
}

// A mode that is not built (ask) names the release that brings it, and
// silent-allow is in force meanwhile; its help says Coming soon instead of
// offering it. A built mode's help never does.
func TestOnlyAskWaitsForItsRelease(t *testing.T) {
	for m, release := range map[rules.Mode]string{
		rules.ModeSilentAllow: "", "": "", rules.ModeSilentDeny: "", rules.ModeBlockAll: "", rules.ModeAsk: "v0.4.0",
	} {
		if got := ModeRelease(m); got != release {
			t.Errorf("release of %q: %q; want %q", m, got, release)
		}
		want := m
		if release != "" {
			want = rules.ModeSilentAllow
		}
		if got := ModeInForce(m); got != want {
			t.Errorf("in force when the files name %q: %q; want %q", m, got, want)
		}
	}
	h, _ := Help("mode")
	for _, c := range h.Choices {
		release := ModeRelease(rules.Mode(c.Value))
		if release != "" && !strings.Contains(c.Meaning, "Coming soon") {
			t.Errorf("mode %s: meaning %q; want it to say Coming soon", c.Value, c.Meaning)
		}
		if release == "" && strings.Contains(c.Meaning, "Coming soon") {
			t.Errorf("mode %s is built and its meaning %q says it comes later", c.Value, c.Meaning)
		}
	}
}

func TestFailActionOfEveryMode(t *testing.T) {
	for m, want := range map[rules.Mode]string{
		rules.ModeSilentAllow: "open", rules.ModeAsk: "open",
		rules.ModeSilentDeny: "closed", rules.ModeBlockAll: "closed", "": "open",
	} {
		if got := FailAction(m); got != want {
			t.Errorf("%q: %q; want %q", m, got, want)
		}
	}
}

func TestCheckFileRefusesWhatOthersCanWrite(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, "")
	p := filepath.Join(f.paths.Dir, RulesFile)
	if err := CheckFile(p, f.owner); err != nil {
		t.Fatalf("a file of mode 0644: %v", err)
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(p, f.owner); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("a file of mode 0666: %v; want ErrUntrusted", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", p); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(p, f.owner); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("a link: %v; want ErrUntrusted", err)
	}
}

// A change is planned against the content in force. While a file holds a
// hand edit that waits for `zoyya import`, or failed and is not in force,
// writing it would erase what the person wrote: the change is refused and
// says the way out. The other file still takes changes.
func TestPlanChangeRefusesWhileTheFileIsNotInForce(t *testing.T) {
	const loosened = "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n"
	cases := []struct {
		name  string
		setup func(f *fixture) *Store
		code  out.Code
		hint  string
	}{
		{"held: a hand edit that loosens", func(f *fixture) *Store {
			f.put(RulesFile, denyCurl)
			s := f.open()
			f.put(RulesFile, loosened)
			s.Reload(context.Background())
			return s
		}, out.RuleChanged, "sudo zoyya import"},
		{"kept: the file failed while running", func(f *fixture) *Store {
			f.put(RulesFile, denyCurl)
			s := f.open()
			f.put(RulesFile, "mode = 7\n")
			s.Reload(context.Background())
			return s
		}, out.ConfigInvalid, "zoyya doctor"},
		{"last good: the file failed at start", func(f *fixture) *Store {
			f.put(RulesFile, denyCurl)
			f.open()
			f.put(RulesFile, "mode = 7\n")
			return f.open()
		}, out.ConfigInvalid, "zoyya doctor"},
		{"strictest: the file and the copy failed", func(f *fixture) *Store {
			f.put(RulesFile, denyCurl)
			f.open()
			if err := os.Chmod(filepath.Join(f.paths.State, LastGoodDir, RulesFile), 0o666); err != nil {
				t.Fatal(err)
			}
			f.put(RulesFile, "mode = 7\n")
			return f.open()
		}, out.ConfigInvalid, "zoyya doctor"},
		{"default: the file failed on a first start", func(f *fixture) *Store {
			f.put(RulesFile, "mode = 7\n")
			return f.open()
		}, out.ConfigInvalid, "zoyya doctor"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := c.setup(f)
			before := f.read(RulesFile)
			_, err := PlanChange(s.Current(), "mode", "block-all")
			var oe *out.Error
			if !errors.As(err, &oe) || oe.Code != string(c.code) || !strings.Contains(oe.Hint, c.hint) ||
				!strings.Contains(oe.Message, RulesFile) {
				t.Fatalf("err = %#v; want %s naming %s with a hint that holds %q", err, c.code, RulesFile, c.hint)
			}
			if f.read(RulesFile) != before {
				t.Fatal("a refused change wrote rules.toml")
			}
			if _, err := PlanChange(s.Current(), "allow-dns", "off"); err != nil {
				t.Fatalf("config.toml is in force and still refused: %v", err)
			}
		})
	}
}

// A file that was not there when the change was planned and is there now
// moved too: the write is refused, and the file a person made stays.
func TestApplyChangeRefusesWhenAMissingFileAppearedSince(t *testing.T) {
	f := newFixture(t)
	s := f.open()
	ch, err := PlanChange(s.Current(), "retention", "60d")
	if err != nil {
		t.Fatal(err)
	}
	f.put(SettingsFile, "retention = \"90d\"\n")
	_, err = s.ApplyChange(context.Background(), ch)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.RuleChanged) {
		t.Fatalf("err = %v; want RULE_CHANGED", err)
	}
	if got := f.read(SettingsFile); got != "retention = \"90d\"\n" {
		t.Fatalf("config.toml = %q; the refused write changed it", got)
	}
}

// A change of the rules is planned against rules.toml as it is and keeps
// the mode; a write of the same rules writes nothing.
func TestPlanRulesWritesTheRulesAndKeepsTheMode(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	snap := s.Current()
	same, err := PlanRules(snap, snap.Local())
	if err != nil || !same.Same {
		t.Fatalf("same rules: %+v, %v", same, err)
	}
	next := snap.Local()
	next.Rules = append(next.Rules, rules.Rule{Host: "example.com", Action: rules.ActionDeny})
	ch, err := PlanRules(snap, next)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Same || ch.File != RulesFile || ch.Base != state(t, snap, RulesFile).Hash {
		t.Fatalf("change %+v", ch)
	}
	got, err := s.ApplyChange(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Local().Rules) != 2 || got.Mode() != rules.ModeSilentDeny {
		t.Fatalf("%d rules, mode %s", len(got.Local().Rules), got.Mode())
	}
	if !strings.Contains(f.read(RulesFile), `host = "example.com"`) {
		t.Fatalf("rules.toml = %q", f.read(RulesFile))
	}
	// Planned against the old file: refused now that it moved.
	if _, err := s.ApplyChange(context.Background(), ch); err == nil {
		t.Fatal("a second write of the same plan passed")
	}
}

func TestPlanRulesRefusesWhileAHandEditIsHeld(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	f.put(RulesFile, "[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n")
	s.Reload(context.Background())
	_, err := PlanRules(s.Current(), s.Current().Local())
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.RuleChanged) {
		t.Fatalf("err = %v; want RULE_CHANGED", err)
	}
}
