package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

func mustParse(t *testing.T, s string) rules.Set {
	t.Helper()
	set, err := rules.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func mustMarshal(t *testing.T, s rules.Set) string {
	t.Helper()
	b, err := rules.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSettingsReadBackWhatTheyWrite(t *testing.T) {
	in := "profile = \"work\"\nask-scope = \"host\"\nallow-dns = \"off\"\nretention = \"90d\"\n" +
		"dns.resolver = \"https://dns.example/dns-query\"\ndns.except = [\"corp.example\", \"lan\"]\n"
	s, err := ParseSettings([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(MarshalSettings(s)); got != in {
		t.Fatalf("written\n%s\nwant\n%s", got, in)
	}
	if v, _ := s.Get("dns.except"); strings.Join(v.List, ",") != "corp.example,lan" {
		t.Fatalf("dns.except %v", v.List)
	}
	if v, _ := s.Get("unknown-network"); v.Text != "nothing" || s.IsSet("unknown-network") {
		t.Fatalf("unknown-network %q, set %v; want the default", v.Text, s.IsSet("unknown-network"))
	}
}

func TestSettingsTakeTheDNSTableForm(t *testing.T) {
	s, err := ParseSettings([]byte("[dns]\nresolver = \"off\"\nexcept = []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !s.IsSet("dns.resolver") || !s.IsSet("dns.except") {
		t.Fatal("the table form was not read")
	}
}

func TestSettingsRefuseBadValues(t *testing.T) {
	cases := []struct{ key, value string }{
		{"allow-dns", "yes"},
		{"ask-scope", "everything"},
		{"retention", "367d"},
		{"retention", "never"},
		{"retention", "2026-12-14T10:05:00Z"},
		{"profile", "two words"},
		{"profile", ""},
		{"dns.resolver", "has space"},
		{"dns.resolver", "\x1b[31m"},
		{"mode", "ask"}, // mode lives in rules.toml
		{"nope", "on"},
	}
	for _, c := range cases {
		t.Run(c.key+"="+c.value, func(t *testing.T) {
			if _, err := (Settings{}).With(c.key, Value{Text: c.value}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err %v; want ErrInvalid", err)
			}
		})
	}
	if _, err := (Settings{}).With("dns.except", Value{List: []string{"bad name"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad host name in dns.except: %v", err)
	}
	if _, err := (Settings{}).With("allow-dns", Value{List: []string{"on"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a list for a switch: %v", err)
	}
}

func TestSettingsRefuseAKeySetTwice(t *testing.T) {
	_, err := ParseSettings([]byte("\"dns.resolver\" = \"a.example\"\n\n[dns]\nresolver = \"b.example\"\n"))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("err %v; want dns.resolver refused as set twice", err)
	}
}

// Every key has a stated direction, and the person row of config set names
// it: a new key cannot loosen from a hand edit or a command by default.
func TestEveryKeyHasAStatedDirection(t *testing.T) {
	when := ""
	for _, c := range tier.ConfirmsOf(tier.Key{Scope: "config", Verb: "set"}) {
		if c.Tier == tier.TierPerson {
			when += c.When
		}
	}
	for _, k := range Keys() {
		if _, ok := tightens[k.Name]; !ok {
			t.Errorf("%s has no stated direction", k.Name)
		}
		family := k.Name
		switch {
		case strings.HasPrefix(k.Name, "allow-"):
			family = "allow-*"
		case strings.HasPrefix(k.Name, "dns."):
			family = "dns.*"
		}
		if !strings.Contains(when, family) {
			t.Errorf("the person row of config set does not name %s: %q", family, when)
		}
	}
}

// The strictest settings turn a switch off only where turning it off is known
// to tighten. A later switch that tightens when on fails here, before the
// strictest base could loosen it.
func TestTheStrictestSettingsTurnOffOnlySwitchesThatWiden(t *testing.T) {
	strict := strictSettings()
	for _, k := range Keys() {
		if !strict.IsSet(k.Name) {
			continue
		}
		v, _ := strict.Get(k.Name)
		if k.Kind != KindSwitch || v.Text != "off" {
			t.Errorf("%s is %q in the strictest settings; only switches are set, to off", k.Name, v.Text)
			continue
		}
		if loosens(k.Name, Value{Text: "on"}, v) {
			t.Errorf("%s: turning it off is not known to tighten, yet the strictest settings turn it off", k.Name)
		}
	}
}

// Turning allow-dns or allow-localhost off cuts lookups or local
// connections for every program, so it waits for the person, as a wide
// deny rule does.
func TestLoosensEveryKeyInEachDirection(t *testing.T) {
	switches := []string{"allow-platform", "allow-installed", "allow-dns", "allow-localhost",
		"allow-simulators", "agent-read", "show-other-users"}
	type row struct {
		key       string
		from, to  Value
		wantHeld  bool
		direction string
	}
	text := func(s string) Value { return Value{Text: s} }
	var rows []row
	for _, k := range switches {
		rows = append(rows,
			row{k, text("off"), text("on"), true, "turned on"},
			row{k, text("on"), text("off"), k == "allow-dns" || k == "allow-localhost", "turned off"})
	}
	rows = append(rows,
		row{"make-rules", text("off"), text("on"), true, "turned on"},
		row{"make-rules", text("on"), text("off"), true, "turned off"},
		row{"profile", text("default"), text("work"), true, "to another"},
		row{"profile", text("work"), text("default"), true, "back"},
		row{"ask-scope", text("domain"), text("host"), true, "narrower"},
		row{"ask-scope", text("host"), text("program"), true, "wider"},
		row{"unknown-network", text("nothing"), text("ask"), true, "to ask"},
		row{"unknown-network", text("ask"), text("nothing"), true, "to nothing"},
		row{"retention", text("30d"), text("60d"), false, "longer"},
		row{"retention", text("60d"), text("30d"), true, "shorter"},
		row{"dns.resolver", text("off"), text("dns.example"), true, "set"},
		row{"dns.resolver", text("dns.example"), text("off"), true, "off"},
		row{"dns.fallback", text("off"), text("dns.example"), true, "set"},
		row{"dns.fallback", text("dns.example"), text("off"), true, "off"},
		row{"dns.except", Value{}, Value{List: []string{"corp.example"}}, true, "a name added"},
		row{"dns.except", Value{List: []string{"corp.example"}}, Value{}, true, "a name removed"},
	)
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.key] = true
		t.Run(r.key+" "+r.direction, func(t *testing.T) {
			if got := loosens(r.key, r.from, r.to); got != r.wantHeld {
				t.Fatalf("loosens = %v; want %v", got, r.wantHeld)
			}
			if loosens(r.key, r.from, r.from) {
				t.Fatal("no change counted as loosening")
			}
		})
	}
	for _, k := range Keys() {
		if !seen[k.Name] {
			t.Errorf("%s has no row in this table", k.Name)
		}
	}
	if !loosens("no-such-key", Value{Text: "a"}, Value{Text: "b"}) {
		t.Error("a key without a direction is not held")
	}
}

// config.toml passes the guard of the rule engine before the TOML library
// reads it, with the same limits as rules.toml: nesting, the parts of a key
// path and its length.
func TestSettingsGoThroughTheGuardOfTheRuleEngine(t *testing.T) {
	cases := []struct{ name, in string }{
		{"brackets nine deep", "dns.except = " + strings.Repeat("[", 9) + strings.Repeat("]", 9) + "\n"},
		{"a key of nine parts", "a.b.c.d.e.f.g.h.i = \"x\"\n"},
		{"a table and a key of nine parts", "[a.b.c.d.e]\nf.g.h.i = \"x\"\n"},
		{"a key longer than 128 bytes", strings.Repeat("k", 129) + " = \"x\"\n"},
		{"a table name longer than 128 bytes", "[" + strings.Repeat("t", 129) + "]\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseSettings([]byte(c.in))
			var le *rules.LimitError
			if !errors.As(err, &le) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err %v; want a rules.LimitError that is ErrInvalid", err)
			}
		})
	}
	// At the limits the guard lets the file through to the key check.
	_, err := ParseSettings([]byte("a.b.c.d.e.f.g.h = \"x\"\n" + strings.Repeat("k", 128) + " = \"x\"\n"))
	var le *rules.LimitError
	if errors.As(err, &le) || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("err %v; want unknown keys, not a limit", err)
	}
}

func TestSettingsNameEveryFault(t *testing.T) {
	_, err := ParseSettings([]byte("allow-dns = \"maybe\"\nask-scope = 3\nwhat = \"x\"\n"))
	for _, want := range []string{"allow-dns", "ask-scope", "what"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err %v; want it to name %s", err, want)
		}
	}
}

func TestWithDoesNotChangeTheOriginal(t *testing.T) {
	a, err := (Settings{}).With("retention", Value{Text: "5d"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := a.With("retention", Value{Text: "6d"})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := a.Get("retention"); v.Text != "5d" {
		t.Fatalf("With changed the settings it was called on: %q", v.Text)
	}
	if v, _ := b.Get("retention"); v.Text != "6d" {
		t.Fatalf("got %q", v.Text)
	}
}

func TestSplitEdit(t *testing.T) {
	const (
		deny     = "[[rule]]\nprogram = \"/bin/a\"\naction = \"deny\"\n"
		denyB    = "[[rule]]\nprogram = \"/bin/b\"\naction = \"deny\"\n"
		allow    = "[[rule]]\nprogram = \"/bin/a\"\nhost = \"x.example\"\naction = \"allow\"\n"
		ask      = "[[rule]]\nprogram = \"/bin/a\"\nhost = \"x.example\"\naction = \"ask\"\n"
		hide     = "[[rule]]\nprogram = \"/bin/a\"\naction = \"hide\"\n"
		notify   = "[[rule]]\nprogram = \"/bin/a\"\naction = \"notify\"\n"
		denyOff  = "[[rule]]\nprogram = \"/bin/a\"\naction = \"deny\"\nenabled = false\n"
		allowOff = "[[rule]]\nprogram = \"/bin/a\"\nhost = \"x.example\"\naction = \"allow\"\nenabled = false\n"
	)
	cases := []struct {
		name, cur, next, want string
		held                  int
	}{
		{"no change", deny, deny, deny, 0},
		{"deny added", deny, deny + "\n" + denyB, deny + "\n" + denyB, 0},
		{"allow added", deny, deny + "\n" + allow, deny, 1},
		{"ask added", deny, deny + "\n" + ask, deny, 1},
		{"hide added", "", hide, "", 1},
		{"notify added", "", notify, notify, 0},
		{"rule added off", "", allowOff, allowOff, 0},
		{"deny removed", deny, "", deny, 1},
		// The rule that is off decides nothing and applies; the live deny stays.
		{"deny switched off", deny, denyOff, denyOff + "\n" + deny, 1},
		{"allow removed", deny + "\n" + allow, deny, deny, 0},
		{"allow made a deny", allow, deny, deny, 0},
		{"deny made an allow", deny, allow, deny, 2},
		{"hide removed", hide, "", "", 0},
		{"ask removed", ask, "", ask, 1},
		{"mode tightened", "mode = \"ask\"\n", "mode = \"block-all\"\n", "mode = \"block-all\"\n", 0},
		{"mode loosened", "mode = \"silent-deny\"\n", "mode = \"ask\"\n", "mode = \"silent-deny\"\n", 1},
		{"mode dropped", "mode = \"ask\"\n", "", "mode = \"ask\"\n", 1},
		{"a twin deny of two removed", deny + "\n" + deny, deny, deny + "\n" + deny, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, held := splitEdit(mustParse(t, c.cur), mustParse(t, c.next))
			if len(held) != c.held {
				t.Fatalf("held %v; want %d parts", held, c.held)
			}
			if g, w := mustMarshal(t, got), mustMarshal(t, mustParse(t, c.want)); g != w {
				t.Fatalf("applied\n%s\nwant\n%s", g, w)
			}
		})
	}
}

func TestSplitEditHoldsAllWhenThePartsDoNotFit(t *testing.T) {
	cur := mustParse(t, "[[rule]]\nid = \"r1\"\nprogram = \"/bin/a\"\naction = \"deny\"\n")
	// The deny r1 narrowed: the old one is held, the new one would apply, and
	// the two would share the id.
	next := mustParse(t, "[[rule]]\nid = \"r1\"\nprogram = \"/bin/a\"\nhost = \"x.example\"\naction = \"deny\"\n")
	got, held := splitEdit(cur, next)
	if mustMarshal(t, got) != mustMarshal(t, cur) || len(held) != 1 || !strings.Contains(held[0], "whole edit") {
		t.Fatalf("applied %+v held %v", got, held)
	}
}

func TestStricterMode(t *testing.T) {
	order := []rules.Mode{"", rules.ModeSilentAllow, rules.ModeAsk, rules.ModeSilentDeny, rules.ModeBlockAll}
	for i, a := range order {
		for j, b := range order {
			want := a
			if modeStrictness(b) > modeStrictness(a) {
				want = b
			}
			if got := StricterMode(a, b); got != want {
				t.Fatalf("StricterMode(%q, %q) = %q; want %q", a, b, got, want)
			}
			if i > 1 && j > 1 && i != j && StricterMode(a, b) != order[max(i, j)] {
				t.Fatalf("StricterMode(%q, %q) is not the later of the two", a, b)
			}
		}
	}
}

// A mode this code does not rank, one the rule engine may add later, counts
// as looser than every mode it knows: a hand edit to it waits for the person,
// and the stricter of it and a known mode is the known one.
func TestAModeWithoutARankIsHeld(t *testing.T) {
	const later = rules.Mode("added-later")
	for _, cur := range []rules.Mode{"", rules.ModeSilentAllow, rules.ModeAsk} {
		got, held := splitEdit(rules.Set{Mode: cur}, rules.Set{Mode: later})
		if got.Mode != cur || len(held) != 1 {
			t.Errorf("from %q: applied mode %q, held %v; want %q kept and the mode held", cur, got.Mode, held, cur)
		}
		if m := StricterMode(later, cur); m != cur {
			t.Errorf("StricterMode(%q, %q) = %q", later, cur, m)
		}
	}
}

func TestFormatOf(t *testing.T) {
	cases := []struct {
		in      string
		want    int
		errWant string
	}{
		{"", 1, ""},
		{"mode = \"ask\"\n", 1, ""},
		{"# format = 9\nmode = \"ask\"\n", 1, ""},
		{"formats = 2\n", 1, ""},
		{"[[rule]]\nformat = 3\n", 1, ""},
		{"format = 2\n", 0, "format 2"},
		{"  format=9 # later\n", 0, "format 9"},
		{"format = 1\n", 0, "no format key"},
		{"format = \"two\"\n", 0, "whole number"},
		{"format = 0\n", 0, "whole number"},
	}
	for _, c := range cases {
		got, err := formatOf([]byte(c.in))
		if c.errWant != "" {
			if err == nil || !strings.Contains(err.Error(), c.errWant) {
				t.Errorf("formatOf(%q) = %d, %v; want an error with %q", c.in, got, err, c.errWant)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("formatOf(%q) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
	if _, err := formatOf([]byte("format = 5\n")); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("a newer format does not match ErrNewerFormat: %v", err)
	}
}

func TestMigrateRunsEachStepInOrder(t *testing.T) {
	steps := map[int]migration{
		1: func(b []byte) ([]byte, error) { return append(b, "+2"...), nil },
		2: func(b []byte) ([]byte, error) { return append(b, "+3"...), nil },
	}
	got, err := migrate([]byte("v1"), 1, 3, steps)
	if err != nil || string(got) != "v1+2+3" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, err := migrate([]byte("v3"), 3, 3, steps); err != nil || string(got) != "v3" {
		t.Fatalf("no step to run: %q %v", got, err)
	}
	if _, err := migrate([]byte("v0"), 0, 3, steps); err == nil {
		t.Fatal("a missing step was skipped")
	}
	bad := map[int]migration{1: func([]byte) ([]byte, error) { return nil, errors.New("boom") }}
	if _, err := migrate([]byte("v1"), 1, 2, bad); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("a failing step: %v", err)
	}
}

// The keys that are built are exactly those zoyyad reads: profile, retention,
// agent-read, show-other-users, allow-dns and allow-localhost. Every other
// key is not in force.
func TestKeysInForceAreTheOnesZoyyadReads(t *testing.T) {
	built := map[string]bool{"profile": true, "retention": true, "agent-read": true, "show-other-users": true,
		"allow-dns": true, "allow-localhost": true}
	for _, k := range Keys() {
		if KeyInForce(k.Name) != built[k.Name] {
			t.Errorf("%s: in force %v, want %v", k.Name, KeyInForce(k.Name), built[k.Name])
		}
	}
}
