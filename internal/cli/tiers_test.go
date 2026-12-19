package cli

import (
	"slices"
	"strings"
	"testing"
)

// A leaf without a tier would run with no protection at all, so this test
// makes adding a command and adding its tier one change.
func TestEveryLeafHasATier(t *testing.T) {
	for _, l := range Leaves() {
		if _, ok := TierOf(l.Key); !ok {
			t.Errorf("%q has no tier row for key %+v", l.Command(), l.Key)
		}
	}
}

// A tier row that no leaf uses is a command that was removed or renamed
// without its row.
func TestEveryTierRowHasALeaf(t *testing.T) {
	used := map[Key]bool{}
	for _, l := range Leaves() {
		used[l.Key] = true
	}
	for k := range tierRows() {
		if !used[k] {
			t.Errorf("tier row %+v matches no leaf", k)
		}
	}
}

func tierOf(t *testing.T, l Leaf) Tier {
	t.Helper()
	got, ok := TierOf(l.Key)
	if !ok {
		t.Fatalf("%q has no tier", l.Command())
	}
	return got
}

// The verbs that only look are read tier, and nothing else is: an agent may
// run a read command without asking anyone.
func TestReadTierIsExactlyTheLookingVerbs(t *testing.T) {
	looking := []string{"list", "show", "get", "status", "doctor", "version", "schema", "check", "read", "export"}
	for _, l := range Leaves() {
		got := tierOf(t, l)
		if slices.Contains(looking, l.Key.Verb) && got != TierRead {
			t.Errorf("%q only looks but is %v tier", l.Command(), got)
		}
		if !slices.Contains(looking, l.Key.Verb) && got == TierRead {
			t.Errorf("%q writes but is read tier", l.Command())
		}
	}
}

// Written out by hand from the safety rules: each use of a command that
// loosens, and the words its person row must name. Loosening means a
// connection that was denied or asked can pass afterwards. An empty cue means
// the command is person-only whatever its flags; a cue that starts with "--"
// is a flag of the command.
var loosening = []struct{ path, cue string }{
	{"rule create", "--action allow"},
	{"rule create", "any program and any host"}, // it cuts the network
	{"rule remove", "a deny rule"},
	{"request allow", ""},
	{"request deny", ""},  // an agent never answers a question
	{"request shell", ""}, // an agent never opens it
	{"config set", "mode silent-allow"},
	{"config set", "profile"},
	{"config set", "allow-*"},
	{"config set", "agent-read on"},
	{"config set", "make-rules on"}, // a silent mode then writes rules that stay
	{"config set", "block-all"},     // it cuts the network
	{"hostlist add", "--kind allow"},
	{"hostlist remove", "a block list"},
	{"rule group edit", "--off"},         // a group that holds deny rules
	{"rule group edit", "--off=false"},   // its allow rules apply again
	{"rule group edit", "--rm-profile"},  // its deny rules stop applying there
	{"rule group edit", "--add-profile"}, // its allow rules apply there
	{"service stop", ""},
	{"service uninstall", ""},
	{"import", ""},            // it may add allow rules
	{"rule group add", ""},    // the outside rules may allow, as an import does
	{"rule group remove", ""}, // it takes out deny rules
	{"profile edit", "--add-group"},
	{"profile edit", "--rm-group"},
	{"profile remove", ""}, // the machine may fall back to a looser profile
	{"profile network edit", "--profile"},
	{"profile network remove", ""},
	{"run", "--allow"}, // the named hosts may pass where a rule denies or asks
}

// names reports whether text names cue as a whole: "--off" is not named by
// "--off=false", and "profile" is not named by "--profile".
func names(text, cue string) bool {
	part := func(b byte) bool {
		return b == '-' || b == '=' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
	}
	for i := 0; ; {
		j := strings.Index(text[i:], cue)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(cue)
		if (start == 0 || !part(text[start-1])) && (end == len(text) || !part(text[end])) {
			return true
		}
		i = start + 1
	}
}

// personRowNaming is the When of the one person row of path that names cue.
func personRowNaming(path, cue string) (string, int) {
	l, _ := leafByCommand(path)
	var found []string
	for _, c := range ConfirmsOf(l.Key) {
		if c.Tier == TierPerson && names(c.When, cue) {
			found = append(found, c.When)
		}
	}
	if len(found) == 1 {
		return found[0], 1
	}
	return "", len(found)
}

func TestLooseningCommandsArePersonOnlyForAnAgent(t *testing.T) {
	for _, tt := range loosening {
		l, ok := leafByCommand(tt.path)
		if !ok {
			t.Errorf("%q is not in the table", tt.path)
			continue
		}
		if tt.cue == "" {
			if tier := tierOf(t, l); tier != TierPerson {
				t.Errorf("%q loosens whatever its flags, so it is person tier, not %v", tt.path, tier)
			}
			continue
		}
		if flag, isFlag := strings.CutPrefix(tt.cue, "--"); isFlag {
			flag, _, _ = strings.Cut(flag, "=")
			flag, _, _ = strings.Cut(flag, " ")
			if !l.HasFlag(flag) {
				t.Errorf("%q has no --%s", tt.path, flag)
			}
		}
		if _, n := personRowNaming(tt.path, tt.cue); n != 1 {
			t.Errorf("%q: %d person rows name %q, want exactly one", tt.path, n, tt.cue)
		}
	}
}

// Every flag of rule edit but the few that change nothing a rule matches or
// does is in its person row: a field changed on a deny rule can narrow it, on
// an allow rule can widen it, and --off can switch either kind. A new rule
// field is person-only for an agent until someone shows it cannot loosen.
func TestEveryRuleEditFlagThatCanLoosenIsPersonOnly(t *testing.T) {
	agentMay := []string{"dry-run", "note", "protected"}
	if got := slices.Sorted(slices.Values(ruleEditAgentFlags)); !slices.Equal(got, agentMay) {
		t.Errorf("rule edit flags an agent may use = %v, want %v", got, agentMay)
	}
	l, _ := leafByCommand("rule edit")
	for _, f := range ruleFields {
		if !l.HasFlag(f) {
			t.Errorf("rule edit has no --%s", f)
		}
	}
	for _, f := range l.Flags {
		if slices.Contains(agentMay, f) {
			continue
		}
		if _, n := personRowNaming("rule edit", "--"+f); n != 1 {
			t.Errorf("rule edit --%s can loosen: %d person rows name it, want exactly one", f, n)
		}
	}
}

// Always person-only, whatever the flags: no flag opens them for an agent.
func TestAlwaysPersonOnly(t *testing.T) {
	for _, path := range []string{
		"request allow", "request deny", "request shell", "service stop", "service uninstall", "import",
		"rule group add", "rule group remove", "profile remove", "profile network remove",
	} {
		l, _ := leafByCommand(path)
		if got := tierOf(t, l); got != TierPerson {
			t.Errorf("%q tier = %v, want person", path, got)
		}
	}
}

// An agent may tighten: creating a deny rule is a change, not a stop.
func TestAnAgentMayCreateADenyRule(t *testing.T) {
	l, _ := leafByCommand("rule create")
	if got := tierOf(t, l); got != TierChange {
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
		l, ok := leafByCommand(path)
		if !ok {
			t.Errorf("%q is not in the table", path)
			continue
		}
		if got := tierOf(t, l); got != tier {
			t.Errorf("%q tier = %v, want %v", path, got, tier)
		}
	}
}

// Each confirm row says when it applies, and names the flag an approval
// takes. A person row has no flag: no flag opens it.
func TestConfirmRowsAreComplete(t *testing.T) {
	n := 0
	for _, l := range Leaves() {
		base := tierOf(t, l)
		for _, c := range ConfirmsOf(l.Key) {
			n++
			if c.When == "" {
				t.Errorf("%q has a confirm row with no condition", l.Command())
			}
			if c.Tier <= base {
				t.Errorf("%q: confirm tier %v is not stricter than the base tier %v", l.Command(), c.Tier, base)
			}
			if c.Tier == TierPerson && c.Flag != "" {
				t.Errorf("%q: a person row has the flag %q, but no flag opens it", l.Command(), c.Flag)
			}
			if c.Tier != TierPerson && c.Flag == "" {
				t.Errorf("%q: a %v row names no flag", l.Command(), c.Tier)
			}
			if c.Flag != "" && !slices.Contains([]string{"--yes", "--allow-dangerous"}, c.Flag) {
				t.Errorf("%q: confirm flag %q is not an approval flag", l.Command(), c.Flag)
			}
		}
		if base == TierPerson && len(ConfirmsOf(l.Key)) > 0 {
			t.Errorf("%q is person-only, so a confirm row adds nothing", l.Command())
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
		l, _ := leafByCommand(path)
		if !slices.ContainsFunc(ConfirmsOf(l.Key), func(c Confirm) bool { return c.Tier == TierProtected && c.Flag == "--yes" }) {
			t.Errorf("%q has no protected row with --yes", path)
		}
	}
}

func TestDangerousAndSafetyRows(t *testing.T) {
	has := func(path string, tier Tier, flag string) {
		t.Helper()
		l, _ := leafByCommand(path)
		if !slices.ContainsFunc(ConfirmsOf(l.Key), func(c Confirm) bool { return c.Tier == tier && c.Flag == flag }) {
			t.Errorf("%q has no %v row with %q", path, tier, flag)
		}
	}
	has("rule remove", TierDangerous, "--yes") // more than 3 rules in one command
	has("update", TierSafety, "--yes")         // to an older version
	has("config set", TierSafety, "--yes")     // retention below the minimum
}

// The agent never switches off the audit: there is no setting and no command for it.
func TestTheAuditCannotBeSwitchedOff(t *testing.T) {
	for _, l := range Leaves() {
		if l.Key.Scope == "audit" && slices.Contains([]string{"set", "remove", "edit", "stop", "uninstall"}, l.Key.Verb) {
			t.Errorf("%q could switch the audit off", l.Command())
		}
	}
}

// Reading needs no rights. Every change needs admin, apart from the few
// commands that only touch the person's own files.
func TestAdminIsNeededForChangesOnly(t *testing.T) {
	for _, l := range Leaves() {
		tier := tierOf(t, l)
		admin := AdminOf(l.Key)
		if tier == TierRead && admin {
			t.Errorf("%q only reads but needs admin", l.Command())
		}
		if tier != TierRead && !admin && !slices.Contains(noAdmin, l.Key) {
			t.Errorf("%q changes things, needs no admin and is not in the exceptions", l.Command())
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

// The Safety line of help is generated from the table: it names the tier
// and every case that needs more.
func TestSafetyLineIsGeneratedFromTheTable(t *testing.T) {
	l, _ := leafByCommand("rule remove")
	line := safetyLine(l.Key)
	if !strings.HasPrefix(line, "Safety: change.") {
		t.Errorf("rule remove safety line = %q", line)
	}
	for _, c := range ConfirmsOf(l.Key) {
		if !strings.Contains(line, c.When) {
			t.Errorf("safety line %q lacks the case %q", line, c.When)
		}
	}
	l, _ = leafByCommand("status")
	if got := safetyLine(l.Key); !strings.HasPrefix(got, "Safety: read.") {
		t.Errorf("status safety line = %q", got)
	}
	l, _ = leafByCommand("request allow")
	if got := safetyLine(l.Key); !strings.Contains(got, "person") {
		t.Errorf("request allow safety line = %q", got)
	}
}

func TestNames(t *testing.T) {
	tests := []struct {
		text, cue string
		want      bool
	}{
		{"switched off (--off)", "--off", true},
		{"switched on (--off=false)", "--off", false},
		{"switched on (--off=false)", "--off=false", true},
		{"a profile is chosen (--profile)", "profile", true},
		{"(--profile)", "profile", false},
		{"an allow-* key", "allow-*", true},
		{"", "--off", false},
	}
	for _, tt := range tests {
		if got := names(tt.text, tt.cue); got != tt.want {
			t.Errorf("names(%q, %q) = %v, want %v", tt.text, tt.cue, got, tt.want)
		}
	}
}
