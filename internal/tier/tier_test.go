package tier

import (
	"go/build"
	"slices"
	"strings"
	"testing"
)

// keyOf is the key of a command written as its words: the first word is the
// noun, the last the verb, and a word between them the area. A built-in has
// only a verb.
func keyOf(path string) Key {
	w := strings.Fields(path)
	k := Key{Verb: w[len(w)-1]}
	if len(w) >= 2 {
		k.Scope = w[0]
	}
	if len(w) == 3 {
		k.Area = w[1]
	}
	return k
}

func tierOf(t *testing.T, path string) Tier {
	t.Helper()
	got, ok := TierOf(keyOf(path))
	if !ok {
		t.Fatalf("%q has no tier", path)
	}
	return got
}

// The package is shared with the daemon, so it must not pull in the command
// line or code that only builds on one operating system.
func TestTierImportsNoCliAndNoPlatformPackage(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"github.com/sgnd/zoyya/internal/cli", "os", "os/exec", "os/user", "os/signal", "syscall", "golang.org/x/sys"}
	for _, imp := range pkg.Imports {
		for _, b := range banned {
			if imp == b || strings.HasPrefix(imp, b+"/") {
				t.Errorf("internal/tier imports %q", imp)
			}
		}
	}
	if len(pkg.Imports) == 0 {
		t.Fatal("no imports read: the check ran on nothing")
	}
}

// Written out by hand from the safety rules: these commands loosen. A
// connection that was denied or asked can pass afterwards. For an agent each
// is person-only, either always or in the case named.
func TestLooseningCommandsArePersonOnlyForAnAgent(t *testing.T) {
	loosening := []string{
		"rule create",       // action allow
		"rule edit",         // a deny turned into an allow, or a deny rule switched off
		"rule remove",       // a deny rule
		"request allow",     // always
		"request deny",      // an agent never answers a question
		"request shell",     // an agent never opens it
		"config set",        // mode silent-allow and the allow-* keys
		"hostlist add",      // --kind allow
		"hostlist remove",   // a block list
		"rule group edit",   // --off of a group that holds deny rules
		"service stop",      // always
		"service uninstall", // always
		"import",            // it may add allow rules
		"rule group add",    // the outside rules may allow, as an import does
		"rule group remove", // it takes out deny rules
		"profile edit",      // --add-group and --rm-group change the rules of a profile
		"profile remove",    // the machine may fall back to a looser profile
		"profile network edit",
		"profile network remove",
	}
	for _, path := range loosening {
		k := keyOf(path)
		if _, ok := TierOf(k); !ok {
			t.Errorf("%q is not in the table", path)
			continue
		}
		if !HasPersonRow(k) {
			t.Errorf("%q loosens, so for an agent it must be person-only (a person row)", path)
		}
	}
}

// A command that only reads or only tightens has no person row.
func TestHasPersonRowIsFalseForACommandAnAgentMayRun(t *testing.T) {
	for _, path := range []string{"status", "rule list", "rule group create", "connection capture start", "run"} {
		if HasPersonRow(keyOf(path)) {
			t.Errorf("%q has a person row", path)
		}
	}
	if HasPersonRow(Key{Verb: "no-such-command"}) {
		t.Error("a key without a row has a person row")
	}
}

// Always person-only, whatever the flags: no flag opens them for an agent.
func TestAlwaysPersonOnly(t *testing.T) {
	for _, path := range []string{
		"request allow", "request deny", "request shell", "service stop", "service uninstall", "import",
		"rule group add", "rule group remove", "profile remove", "profile network remove",
	} {
		if got := tierOf(t, path); got != TierPerson {
			t.Errorf("%q tier = %v, want person", path, got)
		}
	}
}

// An agent may tighten: creating a deny rule is a change, not a stop.
func TestAnAgentMayCreateADenyRule(t *testing.T) {
	if got := tierOf(t, "rule create"); got != TierChange {
		t.Errorf("rule create tier = %v, want change", got)
	}
}

// The tiers of the safety rules, by hand.
func TestTiersOfTheSafetyRules(t *testing.T) {
	want := map[string]Tier{
		"status": TierRead, "connection list": TierRead, "connection show": TierRead,
		"rule list": TierRead, "rule show": TierRead, "rule check": TierRead,
		"audit list": TierRead, "audit show": TierRead, "audit export": TierRead, "audit check": TierRead,
		"export": TierRead, "service read": TierRead, "dns status": TierRead, "dns list": TierRead, "schema": TierRead,
		"profile create": TierChange, "profile edit": TierChange, "profile rename": TierChange,
		"rule group create": TierChange, "rule group update": TierChange, "rule group rename": TierChange,
		"connection capture start": TierChange, "connection capture stop": TierChange, "connection capture remove": TierChange,
		"run": TierChange, "update": TierChange,
	}
	for path, tier := range want {
		got, ok := TierOf(keyOf(path))
		if !ok {
			t.Errorf("%q is not in the table", path)
			continue
		}
		if got != tier {
			t.Errorf("%q tier = %v, want %v", path, got, tier)
		}
	}
}

// Each confirm row says when it applies, and names the flag an approval
// takes. A person row has no flag: no flag opens it.
func TestConfirmRowsAreComplete(t *testing.T) {
	n := 0
	for _, k := range Keys() {
		base, _ := TierOf(k)
		for _, c := range ConfirmsOf(k) {
			n++
			if c.When == "" {
				t.Errorf("%+v has a confirm row with no condition", k)
			}
			if c.Tier <= base {
				t.Errorf("%+v: confirm tier %v is not stricter than the base tier %v", k, c.Tier, base)
			}
			if c.Tier == TierPerson && c.Flag != "" {
				t.Errorf("%+v: a person row has the flag %q, but no flag opens it", k, c.Flag)
			}
			if c.Tier != TierPerson && c.Flag == "" {
				t.Errorf("%+v: a %v row names no flag", k, c.Tier)
			}
			if c.Flag != "" && !slices.Contains([]string{"--yes", "--allow-dangerous"}, c.Flag) {
				t.Errorf("%+v: confirm flag %q is not an approval flag", k, c.Flag)
			}
		}
		if base == TierPerson && len(ConfirmsOf(k)) > 0 {
			t.Errorf("%+v is person-only, so a confirm row adds nothing", k)
		}
	}
	if n == 0 {
		t.Fatal("no confirm rows at all")
	}
}

// Protected targets: a change to a rule or profile marked --protected needs
// the person (--yes, PROTECTED_TARGET).
func TestProtectedRows(t *testing.T) {
	for _, path := range []string{"rule edit", "rule remove", "profile edit", "profile rename"} {
		if !slices.ContainsFunc(ConfirmsOf(keyOf(path)), func(c Confirm) bool { return c.Tier == TierProtected && c.Flag == "--yes" }) {
			t.Errorf("%q has no protected row with --yes", path)
		}
	}
}

func TestDangerousAndSafetyRows(t *testing.T) {
	has := func(path string, tier Tier, flag string) {
		t.Helper()
		if !slices.ContainsFunc(ConfirmsOf(keyOf(path)), func(c Confirm) bool { return c.Tier == tier && c.Flag == flag }) {
			t.Errorf("%q has no %v row with %q", path, tier, flag)
		}
	}
	has("rule remove", TierDangerous, "--yes") // more than 3 rules in one command
	has("update", TierSafety, "--yes")         // to an older version
	has("config set", TierSafety, "--yes")     // retention below the minimum
}

// Reading needs no rights. Every change needs admin, apart from the few
// commands that only touch the person's own files.
func TestAdminIsNeededForChangesOnly(t *testing.T) {
	for _, k := range Keys() {
		base, _ := TierOf(k)
		admin := AdminOf(k)
		if base == TierRead && admin {
			t.Errorf("%+v only reads but needs admin", k)
		}
		if base != TierRead && !admin && !slices.Contains(noAdmin, k) {
			t.Errorf("%+v changes things, needs no admin and is not in the exceptions", k)
		}
	}
	for _, k := range noAdmin {
		if _, ok := TierOf(k); !ok {
			t.Errorf("admin exception %+v is no command", k)
		}
	}
}

func TestTierNames(t *testing.T) {
	want := map[Tier]string{
		TierRead: "read", TierChange: "change", TierProtected: "protected",
		TierDangerous: "dangerous", TierSafety: "safety", TierPerson: "person",
	}
	for tier, name := range want {
		if tier.String() != name {
			t.Errorf("Tier(%d) = %q, want %q", int(tier), tier.String(), name)
		}
	}
	if !(TierRead < TierChange && TierChange < TierProtected && TierProtected < TierDangerous &&
		TierDangerous < TierSafety && TierSafety < TierPerson) {
		t.Error("the tiers are not ordered from the loosest to the strictest")
	}
}

func TestKeysListsEveryRowOnceInOrder(t *testing.T) {
	ks := Keys()
	if len(ks) != len(tierTable) {
		t.Fatalf("Keys() has %d keys, the table %d rows", len(ks), len(tierTable))
	}
	sorted := slices.IsSortedFunc(ks, func(a, b Key) int {
		return strings.Compare(a.Scope+"\x00"+a.Area+"\x00"+a.Verb, b.Scope+"\x00"+b.Area+"\x00"+b.Verb)
	})
	if !sorted {
		t.Error("Keys() is not ordered by noun, area and verb")
	}
}

// The daemon names a command by its words; every key must read back to itself.
func TestKeyOfReadsEveryCommandBack(t *testing.T) {
	for _, k := range Keys() {
		got, ok := KeyOf(k.Command())
		if !ok || got != k {
			t.Errorf("KeyOf(%q) = %+v, %v; want %+v", k.Command(), got, ok, k)
		}
	}
}

func TestKeyOfRefusesWordsWithNoRow(t *testing.T) {
	for _, c := range []string{"", " ", "status ", " status", "rule  create", "frobnicate", "rule", "rule group add extra", "Rule create", "rule\tcreate"} {
		if k, ok := KeyOf(c); ok {
			t.Errorf("KeyOf(%q) = %+v, true; want no key", c, k)
		}
	}
}
