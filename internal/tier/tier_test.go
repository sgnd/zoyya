package tier

import (
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// keyOf is the key of a command written as one string of words.
func keyOf(path string) Key { return KeyOfPath(strings.Fields(path)) }

// The words of a command give its key by position, written out by hand.
func TestKeyOfPathIsNounAreaVerb(t *testing.T) {
	for _, tc := range []struct {
		path []string
		want Key
	}{
		{[]string{"status"}, Key{Verb: "status"}},
		{[]string{"rule", "create"}, Key{Scope: "rule", Verb: "create"}},
		{[]string{"rule", "group", "add"}, Key{Scope: "rule", Area: "group", Verb: "add"}},
		{nil, Key{}},
		{[]string{"rule", "group", "add", "extra"}, Key{}},
	} {
		if got := KeyOfPath(tc.path); got != tc.want {
			t.Errorf("KeyOfPath(%q) = %+v, want %+v", tc.path, got, tc.want)
		}
	}
}

func tierOf(t *testing.T, path string) Tier {
	t.Helper()
	got, ok := TierOf(keyOf(path))
	if !ok {
		t.Fatalf("%q has no tier", path)
	}
	return got
}

// goPlatforms is every system and chip Go builds for: the output of
// `go tool dist list` of Go 1.27.
var goPlatforms = []string{
	"aix/ppc64", "android/386", "android/amd64", "android/arm", "android/arm64",
	"darwin/amd64", "darwin/arm64", "dragonfly/amd64",
	"freebsd/386", "freebsd/amd64", "freebsd/arm", "freebsd/arm64",
	"illumos/amd64", "ios/amd64", "ios/arm64", "js/wasm",
	"linux/386", "linux/amd64", "linux/arm", "linux/arm64", "linux/loong64",
	"linux/mips", "linux/mips64", "linux/mips64le", "linux/mipsle",
	"linux/ppc64", "linux/ppc64le", "linux/riscv64", "linux/s390x",
	"netbsd/386", "netbsd/amd64", "netbsd/arm", "netbsd/arm64",
	"openbsd/386", "openbsd/amd64", "openbsd/arm", "openbsd/arm64", "openbsd/ppc64", "openbsd/riscv64",
	"plan9/386", "plan9/amd64", "plan9/arm", "solaris/amd64", "wasip1/wasm",
	"windows/386", "windows/amd64", "windows/arm64",
}

// The package is shared with the daemon, so it must not pull in the command
// line or code that builds or behaves differently on one platform. It imports
// no package of zoyya at all, so it cannot reach the command line through
// another one.
func TestTierImportsNoCliAndNoPlatformPackage(t *testing.T) {
	forbidden := map[string]bool{"os": true, "os/exec": true, "os/user": true, "os/signal": true, "syscall": true, "unsafe": true, "C": true, "plugin": true, "runtime": true}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked, imports := 0, 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		// The toolchain decides which files a platform builds, from the file
		// name and the build lines. Every file must be built on every one.
		for _, p := range goPlatforms {
			ctxt := build.Default
			ctxt.GOOS, ctxt.GOARCH, _ = strings.Cut(p, "/")
			for _, cgo := range []bool{false, true} {
				ctxt.CgoEnabled = cgo
				ok, err := ctxt.MatchFile(".", name)
				if err != nil {
					t.Fatal(err)
				}
				if !ok {
					t.Errorf("%s: not built on %s (cgo %v)", name, p, cgo)
				}
			}
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "//go:build") || strings.HasPrefix(line, "// +build") || strings.HasPrefix(line, "//go:linkname") {
				t.Errorf("%s: %q makes the file depend on the platform", name, line)
			}
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			imports++
			path := strings.Trim(imp.Path.Value, `"`)
			if forbidden[path] || path == "net" || strings.HasPrefix(path, "net/") ||
				strings.HasPrefix(path, "golang.org/x/sys") || strings.HasPrefix(path, "github.com/sgnd/zoyya/") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	if checked < 3 || imports == 0 {
		t.Fatalf("looked at %d source files and %d imports; the test is not reading the package", checked, imports)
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

// A confirm row whose key has no tier row belongs to no command: a command
// renamed without its confirm rows would lose its person rows unseen.
func TestEveryConfirmRowHasATierRow(t *testing.T) {
	for k := range confirmRows {
		if _, ok := TierOf(k); !ok {
			t.Errorf("confirm rows of %+v belong to no tier row", k)
		}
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
	has("config set", TierSafety, "--yes")     // retention below a minimum, Coming soon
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

// Only the flags of rule edit that change nothing a rule matches or does are
// open to an agent. Written out by hand: a flag added here opens a way to
// narrow a deny rule or widen an allow rule.
func TestRuleEditAgentFlagsAreThoseThatCannotLoosen(t *testing.T) {
	agentMay := []string{"dry-run", "note", "protected"}
	if got := slices.Sorted(slices.Values(ruleEditAgentFlags)); !slices.Equal(got, agentMay) {
		t.Errorf("rule edit flags an agent may use = %v, want %v", got, agentMay)
	}
}

func TestKeysListsEveryRowOnceInOrder(t *testing.T) {
	ks := Keys()
	if len(ks) != len(tierTable) {
		t.Fatalf("Keys() has %d keys, the table %d rows", len(ks), len(tierTable))
	}
	for _, k := range ks {
		if _, ok := tierTable[k]; !ok {
			t.Errorf("Keys() has %+v, which has no row", k)
		}
	}
	sorted := slices.IsSortedFunc(ks, func(a, b Key) int {
		return strings.Compare(a.Scope+"\x00"+a.Area+"\x00"+a.Verb, b.Scope+"\x00"+b.Area+"\x00"+b.Verb)
	})
	if !sorted || len(slices.Compact(slices.Clone(ks))) != len(ks) {
		t.Error("Keys() is not ordered by noun, area and verb, once each")
	}
	if ks[0] != (Key{Verb: "doctor"}) {
		t.Errorf("Keys()[0] = %+v, want the built-in doctor", ks[0])
	}
}

// A key without a row has no tier and no confirm rows, and needs admin: a
// lookup that cannot find the command says so, and a caller that asks only
// whether admin is needed gets the safe answer.
func TestAKeyWithoutARowIsNotFound(t *testing.T) {
	for _, k := range []Key{
		{}, {Verb: "no-such-command"}, {Scope: "rule", Verb: "frobnicate"},
		{Scope: "rule", Verb: "group"}, {Scope: "Rule", Verb: "create"}, {Area: "group", Verb: "create"},
	} {
		if got, ok := TierOf(k); ok || got != 0 {
			t.Errorf("TierOf(%+v) = %v, %v; want no tier and not found", k, got, ok)
		}
		if !AdminOf(k) {
			t.Errorf("AdminOf(%+v) = false for a key without a row; want admin needed", k)
		}
		if cs := ConfirmsOf(k); len(cs) != 0 {
			t.Errorf("ConfirmsOf(%+v) = %v for a key without a row", k, cs)
		}
	}
	// The same lookups find a key that has a row, so the cases above fail
	// for the missing row and not for a broken lookup.
	if got, ok := TierOf(Key{Scope: "rule", Verb: "create"}); !ok || got != TierChange {
		t.Errorf("TierOf(rule create) = %v, %v; want change, found", got, ok)
	}
	if !AdminOf(Key{Scope: "rule", Verb: "create"}) {
		t.Error("AdminOf(rule create) = false; a change needs admin")
	}
	if AdminOf(Key{Scope: "rule", Verb: "list"}) {
		t.Error("AdminOf(rule list) = true; reading needs no admin")
	}
}

// ConfirmsOf hands out a copy: a caller that changes or sorts its result
// does not change the cases of the command for every later reader.
func TestConfirmsOfHandsOutACopy(t *testing.T) {
	k := Key{Scope: "rule", Verb: "edit"}
	before := slices.Clone(confirmRows[k])
	if len(before) < 2 {
		t.Fatalf("rule edit has %d confirm rows; the test needs two", len(before))
	}
	got := ConfirmsOf(k)
	got[0] = Confirm{Tier: TierChange, Flag: "", When: "changed"}
	got[1].Tier = TierChange
	slices.Reverse(got)
	if !slices.Equal(confirmRows[k], before) || !slices.Equal(ConfirmsOf(k), before) {
		t.Errorf("a change to the result of ConfirmsOf reached the table: %v, want %v", confirmRows[k], before)
	}
}

// The field lists are handed out as copies: a caller that changes its copy
// does not change the person row of rule edit.
func TestRuleFieldListsAreCopies(t *testing.T) {
	if fs := RuleFields(); len(fs) != 20 || fs[0] != "program" {
		t.Fatalf("RuleFields() = %v", fs)
	}
	if fs := RuleEditFlags(); len(fs) != 21 || fs[0] != "off" || fs[1] != "program" {
		t.Fatalf("RuleEditFlags() = %v", fs)
	}
	RuleFields()[0] = "changed"
	RuleEditFlags()[0] = "changed"
	if RuleFields()[0] != "program" || RuleEditFlags()[0] != "off" || ruleEditFlags[0] != "off" {
		t.Error("a change to a returned list reached the table")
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
