package cli

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/rules"
)

// readmeSection returns the text of the README under the heading (a line
// "## Name" or "### Name") up to the next heading of the same or a higher
// level.
func readmeSection(t *testing.T, heading string) string {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	level := heading[:strings.Index(heading, " ")+1]
	_, rest, ok := strings.Cut(string(b), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("README.md has no heading %q", heading)
	}
	for _, stop := range []string{"\n## ", "\n" + level} {
		rest, _, _ = strings.Cut(rest, stop)
	}
	return rest
}

// The table of modes has one row per mode, and the row of a mode that is
// not built says Coming soon, so the README never offers a mode that
// `config set mode` refuses.
func TestReadmeModesTableNamesEveryMode(t *testing.T) {
	section := readmeSection(t, "## Modes")
	rows := map[string]string{}
	inTable := false
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break // only the first table: the modes
			}
			continue
		}
		inTable = true
		if m := regexp.MustCompile("^\\| `([a-z-]+)`").FindStringSubmatch(line); m != nil {
			rows[m[1]] = line
		}
	}
	for _, mode := range []rules.Mode{rules.ModeSilentAllow, rules.ModeSilentDeny, rules.ModeBlockAll, rules.ModeAsk} {
		row, ok := rows[string(mode)]
		if !ok {
			t.Errorf("the table of modes has no row for %s", mode)
			continue
		}
		soon := strings.Contains(row, "Coming soon")
		if built := config.ModeRelease(mode) == ""; built == soon {
			t.Errorf("mode %s: built %v, but its row says Coming soon %v: %s", mode, built, soon, row)
		}
	}
	if len(rows) != 4 {
		t.Errorf("the table of modes has %d rows, want 4: %v", len(rows), rows)
	}
}

// The sentence that lists the settings `config set` refuses names exactly
// the keys no code applies: a key that comes into force leaves it in the
// same change.
func TestReadmeListsTheSettingsNotInForce(t *testing.T) {
	section := readmeSection(t, "## Daemon")
	_, list, ok := strings.Cut(section, "`config set` of ")
	if !ok {
		t.Fatal("the Daemon section has no list of the settings that answer NOT_BUILT")
	}
	list, _, ok = strings.Cut(list, "answers `NOT_BUILT`")
	if !ok {
		t.Fatal("the list of settings does not end in \"answers `NOT_BUILT`\"")
	}
	var got []string
	for _, m := range inlineSpan.FindAllStringSubmatch(list, -1) {
		got = append(got, strings.TrimSuffix(m[1], "*"))
	}
	var want []string
	for _, k := range config.Keys() {
		if !config.KeyInForce(k.Name) {
			want = append(want, k.Name)
		}
	}
	covered := func(key string) bool {
		for _, g := range got {
			if g == key || (strings.HasSuffix(g, ".") && strings.HasPrefix(key, g)) {
				return true
			}
		}
		return false
	}
	for _, k := range want {
		if !covered(k) {
			t.Errorf("%s is not in force, and the README does not list it: %v", k, got)
		}
	}
	for _, g := range got {
		if !slices.ContainsFunc(want, func(k string) bool { return k == g || strings.HasPrefix(k, strings.TrimSuffix(g, "*")) }) {
			t.Errorf("the README lists %s as not in force, but it is", g)
		}
	}
}

// Every flag the Rules section names, export and import included, is a
// flag of a rule command, of export or import, or a global one.
func TestReadmeRuleFlagsAreRealFlags(t *testing.T) {
	section := readmeSection(t, "## Rules")
	known := slices.Clone(globalFlags)
	for _, l := range Leaves() {
		if l.Path[0] == "rule" || l.Path[0] == "export" || l.Path[0] == "import" {
			known = append(known, l.Flags...)
		}
	}
	found := regexp.MustCompile(`--([a-z][a-z-]*)`).FindAllStringSubmatch(section, -1)
	if len(found) == 0 {
		t.Fatal("the Rules section names no flag")
	}
	for _, m := range found {
		if !slices.Contains(known, m[1]) {
			t.Errorf("the Rules section names --%s, which no rule, export or import command takes", m[1])
		}
	}
}
