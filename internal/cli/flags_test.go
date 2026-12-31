package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/tier"
)

// Every flag a command has is in the dictionary: one name, one meaning, one type.
func TestEveryFlagIsInTheDictionary(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range flagDefs {
		if seen[f.Name] {
			t.Errorf("flag --%s is in the dictionary twice", f.Name)
		}
		seen[f.Name] = true
		if f.Meaning == "" {
			t.Errorf("flag --%s has no meaning", f.Name)
		}
		if !slices.Contains([]string{"bool", "int", "string", "list", "word", "when", "span"}, f.Type) {
			t.Errorf("flag --%s has type %q", f.Name, f.Type)
		}
	}
	for _, l := range Leaves() {
		for _, name := range l.Flags {
			if _, ok := flagByName(name); !ok {
				t.Errorf("%q has the flag --%s, which is not in the dictionary", l.Command(), name)
			}
		}
	}
	for _, name := range globalFlags {
		if _, ok := flagByName(name); !ok {
			t.Errorf("global flag --%s is not in the dictionary", name)
		}
	}
}

func TestEveryDictionaryFlagIsUsed(t *testing.T) {
	used := map[string]bool{}
	for _, name := range globalFlags {
		used[name] = true
	}
	for _, l := range Leaves() {
		for _, name := range l.Flags {
			used[name] = true
		}
	}
	for _, f := range flagDefs {
		if !used[f.Name] {
			t.Errorf("flag --%s is in the dictionary and no command has it", f.Name)
		}
	}
}

// A short letter keeps one meaning (-o, -y, -h, -f, -n) and is never a
// shorthand for an approval, --dry-run, --port or --user.
func TestShortLettersKeepOneMeaning(t *testing.T) {
	want := map[string]string{"o": "output", "y": "yes", "h": "help", "f": "follow", "n": "limit"}
	got := map[string]string{}
	for _, f := range flagDefs {
		if f.Short == "" {
			continue
		}
		if prev, dup := got[f.Short]; dup {
			t.Errorf("short -%s is %s and %s", f.Short, prev, f.Name)
		}
		got[f.Short] = f.Name
	}
	for s, name := range want {
		if got[s] != name {
			t.Errorf("-%s = %q, want --%s", s, got[s], name)
		}
	}
	if len(got) != len(want) {
		t.Errorf("shorts = %v, want %v", got, want)
	}
	for _, never := range []string{"allow-dangerous", "reveal", "dry-run", "port", "user"} {
		if f, ok := flagByName(never); ok && f.Short != "" {
			t.Errorf("--%s has the short -%s", never, f.Short)
		}
	}
}

// No --json and no --quiet: the output is chosen with -o.
func TestThereIsNoJSONOrQuietFlag(t *testing.T) {
	for _, name := range []string{"json", "quiet", "from", "for", "until-logout", "on", "no-rule", "verbose"} {
		if _, ok := flagByName(name); ok {
			t.Errorf("--%s must not exist", name)
		}
	}
	f, _ := flagByName("output")
	if f.Short != "o" || f.Type != "word" {
		t.Errorf("--output = %+v", f)
	}
}

// Every list command has --limit; every command that changes has --dry-run;
// no command that only looks has it.
func TestDerivedFlags(t *testing.T) {
	for _, l := range Leaves() {
		got, _ := tier.TierOf(l.Key)
		if l.Key.Verb == "list" && !l.HasFlag("limit") {
			t.Errorf("%q is a list and has no --limit", l.Command())
		}
		if l.Key.Verb != "list" && l.HasFlag("limit") {
			t.Errorf("%q has --limit and is not a list", l.Command())
		}
		changes := got != tier.TierRead && l.Key.Verb != "shell"
		if changes != l.HasFlag("dry-run") {
			t.Errorf("%q: tier %v, has --dry-run = %v", l.Command(), got, l.HasFlag("dry-run"))
		}
	}
}

// Edits change a list with --add-X and --rm-X, in pairs.
func TestListFlagsOnEditComeInPairs(t *testing.T) {
	for _, l := range Leaves() {
		for _, name := range l.Flags {
			if rest, ok := strings.CutPrefix(name, "add-"); ok {
				if !l.HasFlag("rm-" + rest) {
					t.Errorf("%q has --add-%s and no --rm-%s", l.Command(), rest, rest)
				}
				if l.Key.Verb != "edit" {
					t.Errorf("%q has --add-%s but is not an edit", l.Command(), rest)
				}
			}
			if rest, ok := strings.CutPrefix(name, "rm-"); ok && !l.HasFlag("add-"+rest) {
				t.Errorf("%q has --rm-%s and no --add-%s", l.Command(), rest, rest)
			}
		}
	}
}

// A switch for a rule or group is --off, and --off=false switches it on.
func TestOffIsABoolAndThereIsNoOn(t *testing.T) {
	f, ok := flagByName("off")
	if !ok || f.Type != "bool" {
		t.Fatalf("--off = %+v", f)
	}
	if _, ok := flagByName("on"); ok {
		t.Error("--on must not exist")
	}
}

// The help of every list flag, at a terminal and in the schema, says that
// its values go in one word with commas; no other flag says so.
func TestEveryListFlagSaysItTakesCommas(t *testing.T) {
	lists := 0
	check := func(where, typ, text string) {
		if list := typ == "list"; list != strings.Contains(text, "separate several with commas: a,b") {
			t.Errorf("%s, type %s: %q", where, typ, text)
		} else if list {
			lists++
		}
	}
	for _, l := range Leaves() {
		text := leafHelp(l).Text
		for _, name := range l.Flags {
			f, _ := flagByName(name)
			_, line, _ := strings.Cut(text, "    --"+name+" ")
			line, _, _ = strings.Cut(line, "\n")
			check(l.Command()+" --help, --"+name, f.Type, line)
		}
	}
	for _, c := range readSchema(t).Commands {
		for _, f := range c.Flags {
			check("schema of "+c.Path+", --"+f.Name, f.Type, f.Usage)
		}
	}
	if lists == 0 {
		t.Error("no list flag was read")
	}
}

// The life of a rule is one flag that takes a span or a word.
func TestExpiresIsTheOnlyLifetimeFlag(t *testing.T) {
	f, ok := flagByName("expires")
	if !ok || f.Type != "span" {
		t.Fatalf("--expires = %+v", f)
	}
	for _, l := range Leaves() {
		if (l.Command() == "rule create" || l.Command() == "request allow" || l.Command() == "request deny") && !l.HasFlag("expires") {
			t.Errorf("%q has no --expires", l.Command())
		}
	}
}

// Only the filters take --since and --until (points in time).
func TestSinceAndUntilAreWhen(t *testing.T) {
	for _, name := range []string{"since", "until"} {
		if f, _ := flagByName(name); f.Type != "when" {
			t.Errorf("--%s has type %q, want when", name, f.Type)
		}
	}
}

func TestRuleCreateTakesAConnectionNotAFile(t *testing.T) {
	l, _ := leafByCommand("rule create")
	if !l.HasFlag("connection") {
		t.Error("rule create has no --connection")
	}
}

// The help of --yes, the approval flag that changes ask for today, says that
// the person check confirms the change, never the flag alone: an agent that
// reads the help must not take the flag for the person's yes.
// --allow-dangerous and --reveal, which nothing asks for yet, say so and
// claim no check.
func TestApprovalFlagHelpNamesThePersonCheck(t *testing.T) {
	want := map[string][]string{
		"yes":             {"a person's yes", "the person check", "never the flag alone"},
		"allow-dangerous": {"a person's yes", "no change asks for it yet"},
		"reveal":          {"a person's yes", "no command reads it yet"},
	}
	for _, name := range approvalFlags {
		f, ok := flagByName(name)
		if !ok {
			t.Fatalf("approval flag --%s is not in the dictionary", name)
		}
		if len(want[name]) == 0 {
			t.Errorf("approval flag --%s has no wording pinned here", name)
		}
		for _, w := range want[name] {
			if !strings.Contains(f.Meaning, w) {
				t.Errorf("--%s meaning %q does not say %q", name, f.Meaning, w)
			}
		}
		if strings.Contains(f.Meaning, "said yes") {
			t.Errorf("--%s meaning %q reads as if the flag were the yes", name, f.Meaning)
		}
	}
	for _, name := range []string{"allow-dangerous", "reveal"} {
		if f, _ := flagByName(name); strings.Contains(f.Meaning, "person check") {
			t.Errorf("--%s meaning %q claims a check that does not run for it yet", name, f.Meaning)
		}
	}
	l, _ := leafByCommand("rule remove")
	text := leafHelp(l).Text
	for _, name := range approvalFlags {
		f, _ := flagByName(name)
		if !strings.Contains(text, f.Meaning) {
			t.Errorf("rule remove --help does not show the meaning of --%s:\n%s", name, text)
		}
	}
}
