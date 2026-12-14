package cli

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/sgnd/zoyya/internal/tier"
)

// The top level is a closed list of 18 names. A new top name needs the owner's yes.
var wantTopLevel = []string{
	"status", "config", "run", "export", "import", "update", "version", "schema",
	"service", "connection", "request", "rule", "profile", "hostlist", "dns",
	"agent", "audit", "doctor",
}

// The verbs are a closed list of 26.
var closedVerbs = []string{
	"add", "create", "edit", "list", "show", "rename", "remove", "check", "run", "shell", "read",
	"start", "stop", "status", "install", "uninstall", "get", "set", "export", "import", "update",
	"version", "schema", "doctor", "allow", "deny",
}

func TestTheTableHasTheSizeOfTheSpec(t *testing.T) {
	ls := Leaves()
	if len(ls) != 66 {
		t.Errorf("%d commands, want 66", len(ls))
	}
	top := TopLevel()
	if len(top) != 18 {
		t.Errorf("%d top names, want 18: %v", len(top), top)
	}
	for _, w := range wantTopLevel {
		if !slices.Contains(top, w) {
			t.Errorf("top name %q is missing", w)
		}
	}
	for _, w := range top {
		if !slices.Contains(wantTopLevel, w) {
			t.Errorf("top name %q is not in the closed list", w)
		}
	}
	verbs := map[string]bool{}
	byRelease := map[string]int{}
	for _, l := range ls {
		verbs[l.Key.Verb] = true
		byRelease[l.Release]++
	}
	if len(verbs) != 26 {
		t.Errorf("%d verbs, want 26", len(verbs))
	}
	want := map[string]int{"v0.1.0": 21, "v0.2.0": 8, "v0.3.0": 4, "v0.4.0": 1, "v0.5.0": 23, "v0.6.0": 9}
	for r, n := range want {
		if byRelease[r] != n {
			t.Errorf("%s carries %d first commands, want %d", r, byRelease[r], n)
		}
	}
	if len(byRelease) != len(want) {
		t.Errorf("releases = %v", byRelease)
	}
}

func TestLeafPathsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range Leaves() {
		if seen[l.Command()] {
			t.Errorf("leaf %q is in the table twice", l.Command())
		}
		seen[l.Command()] = true
	}
}

func TestDepthIsAtMostThreeWordsBeforeName(t *testing.T) {
	for _, l := range Leaves() {
		if len(l.Path) > 3 {
			t.Errorf("%q has %d words, the limit is 3", l.Command(), len(l.Path))
		}
	}
}

func TestEveryVerbIsInTheClosedVocabulary(t *testing.T) {
	for _, l := range Leaves() {
		if !slices.Contains(closedVerbs, l.Key.Verb) {
			t.Errorf("%q uses the verb %q, which is not in the closed vocabulary", l.Command(), l.Key.Verb)
		}
	}
}

// The verb is always the last word and the noun the first: a key never
// holds the full path.
func TestKeyIsNounAreaVerb(t *testing.T) {
	for _, l := range Leaves() {
		n := len(l.Path)
		want := tier.Key{Verb: l.Path[n-1]}
		if n >= 2 {
			want.Scope = l.Path[0]
		}
		if n == 3 {
			want.Area = l.Path[1]
		}
		if l.Key != want {
			t.Errorf("%q key = %+v, want %+v", l.Command(), l.Key, want)
		}
	}
}

func TestKeyLeavesExist(t *testing.T) {
	for _, path := range []string{
		"status", "config show", "config get", "config set", "run", "export", "import", "update",
		"version", "schema", "doctor",
		"service install", "service uninstall", "service start", "service stop", "service read",
		"connection list", "connection show", "connection traffic list",
		"connection capture start", "connection capture stop", "connection capture list", "connection capture remove",
		"request list", "request allow", "request deny", "request shell",
		"rule create", "rule edit", "rule list", "rule show", "rule remove", "rule check",
		"rule group create", "rule group add", "rule group edit", "rule group list", "rule group show",
		"rule group rename", "rule group remove", "rule group update",
		"profile create", "profile edit", "profile list", "profile show", "profile rename", "profile remove",
		"profile network list", "profile network show", "profile network edit", "profile network remove",
		"hostlist add", "hostlist list", "hostlist show", "hostlist remove", "hostlist update",
		"dns status", "dns list", "agent skill install", "agent skill uninstall",
		"agent mcp start", "agent mcp stop", "audit list", "audit show", "audit export", "audit check",
	} {
		if _, ok := leafByCommand(path); !ok {
			t.Errorf("leaf %q is missing from the table", path)
		}
	}
}

// Words the spec leaves out on purpose, and the earlier names that moved.
func TestWordsThatAreNotInTheTable(t *testing.T) {
	for _, path := range []string{
		"list", "test", "delete", "watch", "block", "allow", "mode", "info", "exec",
		"rule export", "rule import", "rule delete", "service show", "service setup",
		"connection shell", "connection traffic show", "request show", "dns show", "dns test",
		"profile use", "agent install", "config list", "inventory", "diff",
	} {
		if _, ok := leafByCommand(path); ok {
			t.Errorf("leaf %q must not exist", path)
		}
	}
}

func leafByCommand(path string) (Leaf, bool) {
	for _, l := range Leaves() {
		if l.Command() == path {
			return l, true
		}
	}
	return Leaf{}, false
}

// Every leaf has the words a help page needs: a Short that follows the help
// rules, a usage and at least two examples.
func TestShortFollowsTheHelpRules(t *testing.T) {
	for _, l := range Leaves() {
		checkShort(t, l.Command(), l.Short, len(l.Path) == 1)
		got, _ := tier.TierOf(l.Key)
		if got == tier.TierPerson && !strings.HasSuffix(l.Short, "(person only)") {
			t.Errorf("%q is person-only, so its Short must end with (person only): %q", l.Command(), l.Short)
		}
		if got != tier.TierPerson && strings.Contains(l.Short, "person only") {
			t.Errorf("%q says person only but its tier is %v", l.Command(), got)
		}
	}
	for path, s := range groupShort {
		checkShort(t, path, s, !strings.Contains(path, " "))
	}
}

func checkShort(t *testing.T, name, s string, top bool) {
	t.Helper()
	limit := 72
	if top {
		limit = 64
	}
	if s == "" {
		t.Errorf("%q has no Short", name)
		return
	}
	if len([]rune(s)) > limit {
		t.Errorf("%q Short is %d characters, the limit is %d: %q", name, len([]rune(s)), limit, s)
	}
	body := strings.TrimSuffix(s, " (person only)")
	if strings.HasSuffix(body, ".") {
		t.Errorf("%q Short ends with a full stop: %q", name, s)
	}
	if !unicode.IsUpper([]rune(s)[0]) {
		t.Errorf("%q Short does not start with a capital: %q", name, s)
	}
	for _, bad := range []string{";", "e.g.", "etc.", "--", "Same as"} {
		if strings.Contains(s, bad) {
			t.Errorf("%q Short contains %q: %q", name, bad, s)
		}
	}
	if strings.Count(s, "(") > 1 {
		t.Errorf("%q Short has more than one parenthesis: %q", name, s)
	}
}

// Every group the table has (every word that is not a leaf) has a Short,
// and no Short is kept for a word that is no group.
func TestEveryGroupHasAShort(t *testing.T) {
	groups := map[string]bool{"": true}
	for _, l := range Leaves() {
		for i := 1; i < len(l.Path); i++ {
			groups[strings.Join(l.Path[:i], " ")] = true
		}
	}
	for g := range groups {
		if groupShort[g] == "" {
			t.Errorf("group %q has no Short", g)
		}
	}
	for g := range groupShort {
		if !groups[g] {
			t.Errorf("Short for %q, which is no group", g)
		}
	}
}

func TestEveryLeafHasAUsageAndTwoExamples(t *testing.T) {
	for _, l := range Leaves() {
		if len(l.Examples) < 2 {
			t.Errorf("%q has %d examples, want at least 2", l.Command(), len(l.Examples))
		}
		for _, ex := range l.Examples {
			if !strings.HasPrefix(ex, "zoyya "+l.Command()) && l.Command() != "run" {
				t.Errorf("%q example %q does not start with the command", l.Command(), ex)
			}
		}
	}
}

// An example that does not parse teaches a command that does not exist.
func TestEveryExampleParses(t *testing.T) {
	for _, l := range Leaves() {
		for _, ex := range l.Examples {
			cmd, _, _ := strings.Cut(ex, "  # ")
			fields := strings.Fields(cmd)
			if len(fields) == 0 || fields[0] != "zoyya" {
				t.Errorf("%q: example %q does not start with zoyya", l.Command(), ex)
				continue
			}
			s := root.scan(fields[1:])
			if s.err != nil || s.leaf == nil || s.help {
				t.Errorf("%q: example %q does not parse: %+v", l.Command(), ex, s.err)
				continue
			}
			if s.leaf.Command() != l.Command() {
				t.Errorf("%q: example %q runs %q", l.Command(), ex, s.leaf.Command())
			}
		}
	}
}

// A command that changes shows a --dry-run line. A line with an approval
// flag is never the first or the only example, comes after a --dry-run line
// of the same command, and ends with "# after a person's yes".
func TestExamplesFollowTheSafetyRules(t *testing.T) {
	approval := []string{"--yes", "--allow-dangerous", "--reveal"}
	hasApproval := func(ex string) bool {
		cmd, _, _ := strings.Cut(ex, "  # ")
		for _, w := range strings.Fields(cmd) {
			if w == "--" {
				break
			}
			if slices.Contains(approval, w) {
				return true
			}
		}
		return false
	}
	for _, l := range Leaves() {
		if l.HasFlag("dry-run") && !slices.ContainsFunc(l.Examples, func(e string) bool { return strings.Contains(e, " --dry-run") }) {
			t.Errorf("%q changes things but has no --dry-run example", l.Command())
		}
		seenDry := false
		for i, ex := range l.Examples {
			if strings.Contains(ex, " --dry-run") {
				seenDry = true
			}
			if !hasApproval(ex) {
				continue
			}
			if i == 0 || !seenDry {
				t.Errorf("%q: the line with an approval flag must come after a --dry-run line: %q", l.Command(), ex)
			}
			if !strings.HasSuffix(ex, "  # after a person's yes") {
				t.Errorf("%q: a line with an approval flag ends with # after a person's yes: %q", l.Command(), ex)
			}
		}
	}
}

// Plain words: a person who has never read a firewall manual understands the help.
func TestHelpUsesPlainWords(t *testing.T) {
	banned := []string{"flow", "socket", "egress", "verdict", "permit", "drop"}
	check := func(where, text string) {
		for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) }) {
			if slices.Contains(banned, w) {
				t.Errorf("%s uses %q: %q", where, w, text)
			}
		}
	}
	for _, l := range Leaves() {
		check(l.Command(), l.Short)
		for _, ex := range l.Examples {
			check(l.Command(), ex)
		}
	}
	for g, s := range groupShort {
		check(g, s)
	}
}

// Examples use the one table of sample names: programs Spotify, curl,
// Chrome; hosts example.com, *.github.com; profiles office, public-wifi;
// lists ads, trackers; groups streaming. Throwaway names are not among them.
func TestExamplesDoNotUseThrowawayNames(t *testing.T) {
	banned := []string{"foo", "bar", "baz", "test1", "my-", "xyz"}
	for _, l := range Leaves() {
		for _, ex := range l.Examples {
			for _, b := range banned {
				if strings.Contains(ex, b) {
					t.Errorf("%q example %q uses a name outside the sample names", l.Command(), ex)
				}
			}
		}
	}
}

func TestReleasesAreKnownVersions(t *testing.T) {
	for _, l := range Leaves() {
		switch l.Release {
		case "v0.1.0", "v0.2.0", "v0.3.0", "v0.4.0", "v0.5.0", "v0.6.0":
		default:
			t.Errorf("%q has release %q", l.Command(), l.Release)
		}
	}
}

// A leaf without a tier would run with no protection at all, so this test
// makes adding a command and adding its tier one change.
func TestEveryLeafHasATier(t *testing.T) {
	for _, l := range Leaves() {
		if _, ok := tier.TierOf(l.Key); !ok {
			t.Errorf("%q has no tier row for key %+v", l.Command(), l.Key)
		}
	}
}

// A tier row that no leaf uses is a command that was removed or renamed
// without its row.
func TestEveryTierRowHasALeaf(t *testing.T) {
	used := map[tier.Key]bool{}
	for _, l := range Leaves() {
		used[l.Key] = true
	}
	for _, k := range tier.Keys() {
		if !used[k] {
			t.Errorf("tier row %+v matches no leaf", k)
		}
	}
}

func tierOf(t *testing.T, l Leaf) tier.Tier {
	t.Helper()
	got, ok := tier.TierOf(l.Key)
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
		if slices.Contains(looking, l.Key.Verb) && got != tier.TierRead {
			t.Errorf("%q only looks but is %v tier", l.Command(), got)
		}
		if !slices.Contains(looking, l.Key.Verb) && got == tier.TierRead {
			t.Errorf("%q writes but is read tier", l.Command())
		}
	}
}

// The agent never switches off the audit: there is no setting and no command for it.
func TestTheAuditCannotBeSwitchedOff(t *testing.T) {
	for _, l := range Leaves() {
		if l.Key.Scope == "audit" && slices.Contains([]string{"set", "remove", "edit", "stop", "uninstall"}, l.Key.Verb) {
			t.Errorf("%q could switch the audit off", l.Command())
		}
	}
}

func personWhen(path string) string {
	l, _ := leafByCommand(path)
	var when []string
	for _, c := range tier.ConfirmsOf(l.Key) {
		if c.Tier == tier.TierPerson {
			when = append(when, c.When)
		}
	}
	return strings.Join(when, " ")
}

// A person row that covers one flag names that flag, so the table says which
// use of the command a person has to run.
func TestPersonRowsNameTheFlagTheyCover(t *testing.T) {
	cover := map[string][]string{
		"rule group edit":      {"--rm-profile"},
		"profile edit":         {"--add-group", "--rm-group"},
		"profile network edit": {"--profile"},
	}
	for path, flags := range cover {
		l, _ := leafByCommand(path)
		all := personWhen(path)
		for _, f := range flags {
			if !strings.Contains(all, f) {
				t.Errorf("%q has no person row that covers %s: %q", path, f, all)
			}
			if !l.HasFlag(strings.TrimPrefix(f, "--")) {
				t.Errorf("%q: the person row names %s, which the command does not have", path, f)
			}
		}
	}
}

// The person row of config set covers every key that loosens, and the one of
// rule edit every edit that narrows a deny rule.
func TestPersonRowsCoverTheKeysAndEditsThatLoosen(t *testing.T) {
	for _, w := range []string{"silent-allow", "profile", "allow-*", "agent-read", "block-all"} {
		if got := personWhen("config set"); !strings.Contains(got, w) {
			t.Errorf("the config set person row lacks %q: %q", w, got)
		}
	}
	for _, w := range []string{"--host", "--program", "--expires", "--priority", "switched off", "becomes an allow"} {
		if got := personWhen("rule edit"); !strings.Contains(got, w) {
			t.Errorf("the rule edit person row lacks %q: %q", w, got)
		}
	}
	l, _ := leafByCommand("rule edit")
	for _, f := range []string{"host", "program", "expires", "priority", "off"} {
		if !l.HasFlag(f) {
			t.Errorf("rule edit has no --%s", f)
		}
	}
}
