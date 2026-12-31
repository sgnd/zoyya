package cli

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/tier"
)

func TestTopLevelHelpHasStartHereAndTheGroups(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}} {
		r := run(t, true, args...)
		if r.code != 0 || r.stderr != "" {
			t.Fatalf("%v: %+v", args, r)
		}
		start := strings.Index(r.stdout, "Start here")
		if start < 0 {
			t.Fatalf("no Start here in %q", r.stdout)
		}
		// Five commands, in the order of first use, with sudo where the
		// command needs admin rights.
		want := []string{
			"sudo zoyya service install", "zoyya status", "zoyya connection list --follow",
			"zoyya connection list --group program", "zoyya doctor",
		}
		last := start
		for _, w := range want {
			i := strings.Index(r.stdout[last:], w)
			if i < 0 {
				t.Errorf("Start here lacks %q after position %d in %q", w, last, r.stdout)
				continue
			}
			last += i
		}
		for _, h := range []string{"Built-in", "Zoyya's own", "About Zoyya"} {
			if !strings.Contains(r.stdout, h) {
				t.Errorf("help lacks the group %q", h)
			}
		}
		for _, name := range wantTopLevel {
			if !strings.Contains(r.stdout, "  "+name+" ") {
				t.Errorf("help lacks the name %q", name)
			}
		}
	}
}

// The five commands of "Start here" are real commands, written with sudo
// exactly when they need admin rights, and none sets a mode: the modes that
// hold back or ask are not built.
func TestStartHereCommandsParse(t *testing.T) {
	if len(startHere) != 5 {
		t.Fatalf("%d start commands, want 5", len(startHere))
	}
	for _, c := range startHere {
		args, sudo := startArgs(c)
		if args == nil {
			t.Errorf("%q does not start with zoyya or sudo zoyya", c)
			continue
		}
		s := root.scan(args)
		if s.err != nil || s.leaf == nil {
			t.Errorf("%q does not parse: %v", c, s.err)
			continue
		}
		if admin := tier.AdminOf(s.leaf.Key); sudo != admin {
			t.Errorf("%q: sudo %v, the tier table says admin rights %v", c, sudo, admin)
		}
		if s.leaf.Key == tier.KeyOfPath([]string{"config", "set"}) {
			t.Errorf("Start here offers %q", c)
		}
	}
}

// The top-level groups hold every top name once.
func TestTopLevelGroupsHoldEveryNameOnce(t *testing.T) {
	var all []string
	for _, g := range topGroups {
		all = append(all, g.names...)
	}
	slices.Sort(all)
	want := slices.Clone(wantTopLevel)
	slices.Sort(want)
	if !slices.Equal(all, want) {
		t.Errorf("groups hold %v, want %v", all, want)
	}
}

func TestHelpListsTheNextWordsWithTheirShorts(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{[]string{"rule", "--help"}, []string{"create", "edit", "list", "group", "check"}},
		{[]string{"rule", "group", "-h"}, []string{"create", "add", "update"}},
		{[]string{"connection", "--help"}, []string{"traffic", "capture", "list", "show"}},
		{[]string{"agent", "-h"}, []string{"skill", "mcp"}},
		{[]string{"rules", "--help"}, []string{"zoyya rule <command>"}},
	}
	for _, tt := range tests {
		r := run(t, true, tt.args...)
		if r.code != 0 || r.stderr != "" {
			t.Errorf("%v: %+v", tt.args, r)
		}
		for _, w := range tt.want {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("%v: help %q lacks %q", tt.args, r.stdout, w)
			}
		}
	}
	// Each next word comes with the Short of the thing it names.
	r := run(t, true, "service", "--help")
	if !strings.Contains(r.stdout, "start") || !strings.Contains(r.stdout, "Start the service") {
		t.Errorf("service help = %q", r.stdout)
	}
}

func TestLeafHelpHasUsageSafetyFlagsAndExamples(t *testing.T) {
	r := run(t, true, "rule", "create", "--help")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	for _, w := range []string{
		"usage: zoyya rule create [flags]", "Create a rule", "Safety: change.", "--action",
		"--dry-run", "--connection", "Examples:", "zoyya rule create --program Spotify --action deny",
		"Flags:", "-o, --output",
	} {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("help lacks %q:\n%s", w, r.stdout)
		}
	}
	// A name in the middle of the line does not stop help.
	r2 := run(t, true, "rule", "show", "12", "--help")
	if r2.code != 0 || !strings.Contains(r2.stdout, "usage: zoyya rule show NAME") {
		t.Errorf("rule show 12 --help = %+v", r2)
	}
}

// Every leaf has a help page with the same parts.
func TestEveryLeafHasHelp(t *testing.T) {
	for _, l := range Leaves() {
		r := run(t, true, append(append([]string{}, l.Path...), "--help")...)
		if r.code != 0 || r.stderr != "" {
			t.Errorf("%q --help: %+v", l.Command(), r)
			continue
		}
		for _, w := range []string{"usage: zoyya " + l.Command(), l.Short, "Safety: ", "Examples:", l.Examples[0]} {
			if !strings.Contains(r.stdout, w) {
				t.Errorf("%q help lacks %q", l.Command(), w)
			}
		}
	}
}

var (
	longFlag   = regexp.MustCompile(`--[a-z][a-z-]*`)
	usageUpper = regexp.MustCompile(`[A-Z][A-Z_]+`)
)

// Every leaf has a long help that is true to the table: it says more than
// the Short, explains each word of the usage line, and names only flags the
// command has. No long help is kept for a command that is not in the table.
// TestHelpNamesOnlyRealCommands checks the commands it names.
func TestEveryLeafHasALongHelpTrueToTheTable(t *testing.T) {
	for _, l := range Leaves() {
		if l.Long == "" {
			t.Errorf("%q has no long help", l.Command())
			continue
		}
		if !strings.HasSuffix(l.Long, ".") || strings.TrimSuffix(l.Long, ".") == l.Short {
			t.Errorf("%q long help must be sentences that say more than its Short: %q", l.Command(), l.Long)
		}
		words := usageUpper.FindAllString(l.Long, -1)
		for _, w := range usageUpper.FindAllString(l.Args, -1) {
			if !slices.Contains(words, w) {
				t.Errorf("%q long help does not explain %s of its usage: %q", l.Command(), w, l.Long)
			}
		}
		for _, f := range longFlag.FindAllString(l.Long, -1) {
			if name := strings.TrimPrefix(f, "--"); !l.HasFlag(name) && !slices.Contains(globalFlags, name) {
				t.Errorf("%q long help names %s, which it does not have", l.Command(), f)
			}
		}
	}
	for path := range longs {
		if _, ok := leafByCommand(path); !ok {
			t.Errorf("long help for %q, which is no command", path)
		}
	}
}

// The long help of a command that runs names each of its flags and values
// that does not work yet, so the rest reads as working and is.
func TestLongHelpNamesWhatIsComingSoon(t *testing.T) {
	rule := []string{"`--profile`", "`--group`", "`--direction incoming`", "`quit`", "`logout`", "`restart`", "`--action ask`"}
	for command, want := range map[string][]string{
		"rule create":     append([]string{"`--connection`"}, rule...),
		"rule edit":       rule,
		"rule list":       {"other kinds", "`--usage`"},
		"export":          {"`--only settings`", "`--kind`"},
		"import":          {"`--only settings`"},
		"connection list": {"`--denied`"},
		"service read":    {"`--debug`"},
	} {
		l, _ := leafByCommand(command)
		for _, w := range append([]string{"Coming soon"}, want...) {
			if !strings.Contains(l.Long, w) {
				t.Errorf("%q long help does not name %s as Coming soon: %q", command, w, l.Long)
			}
		}
	}
}

// Help shows the long help, for a person and for an agent, and says Coming
// soon at its end exactly when the command is not built.
func TestHelpShowsTheLongHelp(t *testing.T) {
	for _, l := range Leaves() {
		args := append(append([]string{}, l.Path...), "--help")
		var d struct {
			Long string `json:"long"`
		}
		if err := json.Unmarshal(decode(t, run(t, false, args...).stdout).Data, &d); err != nil {
			t.Fatal(err)
		}
		if text := run(t, true, args...).stdout; !strings.HasPrefix(d.Long, l.Long) || !strings.Contains(text, d.Long) {
			t.Errorf("%q help shows %q and %q, want %q in both", l.Command(), d.Long, text, l.Long)
		}
		_, built := handlers[l.Key]
		if soon := strings.HasSuffix(d.Long, "Coming soon: this command does not run yet."); soon == built {
			t.Errorf("%q: built %v, help %q", l.Command(), built, d.Long)
		}
	}
}

// An agent reads one envelope on stdout, also for help.
func TestHelpForAnAgentIsAnEnvelope(t *testing.T) {
	r := run(t, false, "rule", "group", "--help")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	e := decode(t, r.stdout)
	var d struct {
		Usage    string `json:"usage"`
		Short    string `json:"short"`
		Commands []struct {
			Name  string `json:"name"`
			Short string `json:"short"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if !e.OK || e.Command != "rule group" || d.Usage != "zoyya rule group <command>" || d.Short == "" {
		t.Errorf("envelope = %+v data = %+v", e, d)
	}
	var names []string
	for _, c := range d.Commands {
		if c.Short == "" {
			t.Errorf("%q has no short", c.Name)
		}
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"create", "add", "edit", "list", "show", "rename", "remove", "update"}) {
		t.Errorf("commands = %v", names)
	}

	e = decode(t, run(t, false, "rule", "remove", "--help").stdout)
	var leaf struct {
		Usage    string   `json:"usage"`
		Short    string   `json:"short"`
		Tier     string   `json:"tier"`
		Safety   string   `json:"safety"`
		Flags    []string `json:"flags"`
		Examples []string `json:"examples"`
	}
	if err := json.Unmarshal(e.Data, &leaf); err != nil {
		t.Fatal(err)
	}
	if !e.OK || e.Command != "rule remove" || leaf.Usage != "zoyya rule remove NAME... [flags]" || leaf.Tier != "change" ||
		!strings.HasPrefix(leaf.Safety, "Safety: change.") || !slices.Contains(leaf.Flags, "dry-run") || len(leaf.Examples) < 2 {
		t.Errorf("leaf envelope = %+v data = %+v", e, leaf)
	}
}

// There is no help command and no help topic: --help at each level is the help.
func TestThereIsNoHelpCommand(t *testing.T) {
	r := run(t, false, "help")
	if r.code != 2 {
		t.Errorf("zoyya help: exit %d, want 2", r.code)
	}
	if _, ok := leafByCommand("help"); ok {
		t.Error("help is in the table")
	}
}

// The help of a person-only command says so twice: its Short, typed in the
// table, ends with (person only), and the Safety line is generated from the
// tier. A table test ties the Short to the tier.
func TestPersonOnlyHelp(t *testing.T) {
	r := run(t, true, "request", "allow", "--help")
	if !strings.Contains(r.stdout, "(person only)") || !strings.Contains(r.stdout, "Safety: person.") {
		t.Errorf("request allow help = %q", r.stdout)
	}
}

// The usage line names its words: NAME, FILE, URL, PROGRAM...
func TestUsageLinesUseTheStandardWords(t *testing.T) {
	allowed := map[string]bool{
		"NAME": true, "NAME...": true, "FILE": true, "URL": true, "PROGRAM": true, "CONNECTION": true,
		"REQUEST": true, "KEY": true, "VALUE": true, "NEW_NAME": true, "COMMAND...": true,
		"[NAME]": true, "[FILE]": true, "[VALUE]": true, "[AGENT]": true, "--": true, "FILE|URL": true,
	}
	for _, l := range Leaves() {
		for _, w := range strings.Fields(l.Args) {
			if !allowed[w] {
				t.Errorf("%q usage uses the word %q", l.Command(), w)
			}
		}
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
	for _, c := range tier.ConfirmsOf(l.Key) {
		if !strings.Contains(line, c.When) {
			t.Errorf("safety line %q lacks the case %q", line, c.When)
		}
	}
	// A case with a flag names the person check: the flag alone is not the
	// person's yes.
	if want := "a person runs it with `--yes` and confirms it at the person check"; !strings.Contains(line, want) ||
		strings.Contains(line, "after a person's yes") {
		t.Errorf("rule remove safety line = %q; want it to say %q", line, want)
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

// A safety-tier case is not checked on its own yet: its help says that the
// person check applies meanwhile, not that a flag opens it. config set has
// such a case (a shorter retention).
func TestSafetyCaseHelpNamesThePersonCheck(t *testing.T) {
	want := "zoyyad does not check this case on its own yet; meanwhile a change in this case needs a person's yes at the person check."
	k := tier.Key{Scope: "config", Verb: "set"}
	seen := false
	for _, c := range tier.ConfirmsOf(k) {
		if c.Tier == tier.TierSafety {
			seen = true
			if line := safetyLine(k); !strings.Contains(line, "When "+c.When+": "+want) {
				t.Errorf("config set safety line = %q; want the case %q to say %q", line, c.When, want)
			}
		}
	}
	if !seen {
		t.Fatal("config set has no safety-tier case; pin this help on another command")
	}
}

// Exit code 6 in the schema names the person check: no flag alone is an
// approval.
func TestExitCodeSixNamesThePersonCheck(t *testing.T) {
	if got, want := schemaExitCodes["6"], "needs a person's yes at the person check, or admin rights"; got != want {
		t.Errorf("exit code 6 = %q; want %q", got, want)
	}
}
