package cli

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

var (
	inlineSpan = regexp.MustCompile("`([^`\n]+)`")
	spanWord   = regexp.MustCompile(`^[a-z][a-z-]*$`)
	upperWord  = regexp.MustCompile(`^[A-Z]+$`)
)

// exactDescend follows words through the table by their official names:
// a synonym such as ls is not a command word in a document. It stops at a
// leaf. used is the number of words that named a command.
func exactDescend(words []string) (leaf bool, used int) {
	at := root
	for _, w := range words {
		c, ok := at.kids[w]
		if !ok {
			return false, used
		}
		used++
		at = c
		if at.leaf != nil {
			return true, used
		}
	}
	return false, used
}

// unknownCommands returns every command a document names that is not in the
// table. A command is a code span or a line of a code block that starts with
// "zoyya ". Words are read up to the first flag or placeholder.
func unknownCommands(doc string) []string {
	var bad []string
	for _, c := range commandSpans(doc) {
		if !strings.HasPrefix(c, "zoyya ") {
			continue
		}
		fields := strings.Fields(c) // at least "zoyya"
		var words []string
		for _, w := range fields[1:] {
			if !spanWord.MatchString(w) {
				break
			}
			words = append(words, w)
		}
		if len(words) == 0 && len(fields) > 1 {
			// `zoyya --help` is a command; `zoyya NOUN VERB` is a shape, not a command.
			if fields[1] == "--help" || fields[1] == "-h" || upperWord.MatchString(fields[1]) {
				continue
			}
		}
		leaf, used := exactDescend(words)
		if strings.Contains(c, " --help") || strings.Contains(c, " -h") {
			// Help may stop at any level, but every word must be in the table.
			if used == len(words) || leaf {
				continue
			}
		} else if leaf {
			continue
		}
		bad = append(bad, c)
	}
	return bad
}

// commandSpans returns every code span and every line of a code block, a
// leading "$ " taken off.
func commandSpans(doc string) []string {
	var found []string
	inFence := false
	for _, line := range strings.Split(doc, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			found = append(found, strings.TrimPrefix(trim, "$ "))
			continue
		}
		for _, m := range inlineSpan.FindAllStringSubmatch(line, -1) {
			found = append(found, m[1])
		}
	}
	return found
}

// A span with no word after the name is flagged, not a crash.
func TestUnknownCommandsFlagsABareName(t *testing.T) {
	want := []string{"zoyya ", "zoyya  "}
	if got := unknownCommands("`zoyya ` and `zoyya  `\n"); !slices.Equal(got, want) {
		t.Errorf("flagged = %q, want %q", got, want)
	}
}

func TestUnknownCommandsFindsWhatIsNotInTheTable(t *testing.T) {
	doc := "Run `zoyya status` or `zoyya rule list --kind user`, then `zoyya rule group create streaming`.\n" +
		"`zoyya rule --help` and `zoyya --help` show the next words; the shape is `zoyya NOUN VERB [NAME]`.\n" +
		"```\n$ zoyya run --allow github.com -- npm install\nzoyya connection traffic list\n```\n"
	if got := unknownCommands(doc); len(got) != 0 {
		t.Errorf("real commands flagged: %v", got)
	}
	bad := "`zoyya frobnicate`, `zoyya rule delete 1`, `zoyya rule`, `zoyya rule ls` and `zoyya rules list`.\n" +
		"```\nzoyya block\nzoyya connection traffic show\n```\n"
	want := []string{
		"zoyya frobnicate", "zoyya rule delete 1", "zoyya rule", "zoyya rule ls", "zoyya rules list",
		"zoyya block", "zoyya connection traffic show",
	}
	if got := unknownCommands(bad); !slices.Equal(got, want) {
		t.Errorf("flagged = %v, want %v", got, want)
	}
}

// Every Markdown file of the repository may only name commands the table has.
func TestDocsNameOnlyRealCommands(t *testing.T) {
	files, err := filepath.Glob("../../*.md")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, more...)
	skills, err := filepath.Glob("../../skills/*/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, skills...)
	// filepath.Glob gives ..\..\README.md on Windows; compare and report in slash form.
	for i, f := range files {
		files[i] = filepath.ToSlash(f)
	}
	for _, want := range []string{"../../README.md", "../../AGENTS.md", "../../skills/zoyya/SKILL.md"} {
		if !slices.Contains(files, want) {
			t.Fatalf("%s is not among the files checked: %v", want, files)
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range unknownCommands(string(b)) {
			t.Errorf("%s names %q, which is not in the command table", f, c)
		}
	}
}

// Help and the examples say only official names too.
func TestHelpNamesOnlyRealCommands(t *testing.T) {
	var docs []string
	for _, l := range Leaves() {
		docs = append(docs, l.Short, strings.ReplaceAll(l.Long, "`sudo zoyya ", "`zoyya "))
		for _, ex := range l.Examples {
			docs = append(docs, "`"+strings.SplitN(ex, "  # ", 2)[0]+"`")
		}
	}
	for _, s := range groupShort {
		docs = append(docs, s)
	}
	for _, c := range startHere {
		docs = append(docs, "`"+c+"`")
	}
	for _, bad := range unknownCommands(strings.Join(docs, "\n")) {
		t.Errorf("help names %q, which is not in the command table", bad)
	}
}

// The README's Commands section lists the top-level names. It must be the
// table's list, no more and no fewer.
func TestReadmeCommandsSectionMatchesTheTable(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n## Commands\n")
	if !ok {
		t.Fatal("README.md has no Commands section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var got []string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		for _, m := range inlineSpan.FindAllStringSubmatch(line, -1) {
			got = append(got, m[1])
		}
	}
	want := TopLevel()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("README Commands names %v, table top level is %v", got, want)
	}
}

// readmeBlockMax is the most characters one block of prose in the README
// may hold: a paragraph, or one paragraph of a list item.
const readmeBlockMax = 1200

// readmeBlocks are the blocks of prose of a Markdown text: the lines between
// blank lines, outside code blocks, tables and headings, with a list item
// starting a block of its own. Each comes with the line it starts on.
func readmeBlocks(text string) (blocks []string, lines []int) {
	code := false
	var cur []string
	start := 0
	flush := func() {
		if len(cur) > 0 {
			blocks = append(blocks, strings.Join(cur, " "))
			lines = append(lines, start)
		}
		cur = nil
	}
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "```"):
			flush()
			code = !code
			continue
		case code:
			continue
		case trimmed == "", strings.HasPrefix(trimmed, "|"), strings.HasPrefix(trimmed, "#"):
			flush()
			continue
		case strings.HasPrefix(trimmed, "- "), strings.HasPrefix(trimmed, "* "):
			flush()
		}
		if len(cur) == 0 {
			start = i + 1
		}
		cur = append(cur, trimmed)
	}
	flush()
	return blocks, lines
}

// No block of the README is a wall of text, so a newcomer can read it to
// its end. Seen 2026-12-29: the Daemon section was one paragraph of more
// than 12,000 characters, and a reader gave up on it.
func TestReadmeHasNoWallOfText(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks, lines := readmeBlocks(string(b))
	if len(blocks) < 50 {
		t.Fatalf("read only %d blocks of prose in README.md", len(blocks))
	}
	for i, block := range blocks {
		if n := len([]rune(block)); n > readmeBlockMax {
			t.Errorf("README.md line %d starts a block of %d characters, more than %d: split it at a sentence: %.60s…", lines[i], n, readmeBlockMax, block)
		}
	}
}

func TestReadmeBlocksSplitAsMarkdownDoes(t *testing.T) {
	text := "# Title\n\nOne line\nand the next.\n\n- an item\n  its next line\n- another\n\n  a second paragraph\n\n| a | table |\n\n```\ncode that is long\n```\nlast"
	blocks, lines := readmeBlocks(text)
	want := []string{"One line and the next.", "- an item its next line", "- another", "a second paragraph", "last"}
	if !slices.Equal(blocks, want) {
		t.Errorf("blocks = %q, want %q", blocks, want)
	}
	if !slices.Equal(lines, []int{3, 6, 8, 10, 17}) {
		t.Errorf("lines = %v", lines)
	}
}

// The layout table of AGENTS.md names every folder that holds code.
func TestAgentsLayoutNamesEveryPackageFolder(t *testing.T) {
	b, err := os.ReadFile("../../AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	var folders []string
	for _, pattern := range []string{"../../cmd/*", "../../internal/*"} {
		dirs, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range dirs {
			if fi, err := os.Stat(d); err == nil && fi.IsDir() {
				folders = append(folders, strings.TrimPrefix(filepath.ToSlash(d), "../../"))
			}
		}
	}
	if len(folders) < 3 {
		t.Fatalf("found only %v", folders)
	}
	for _, f := range folders {
		if !strings.Contains(doc, "`"+f+"`") {
			t.Errorf("AGENTS.md does not name the folder %s in its layout table", f)
		}
	}
}

// The README's line on synonyms names every synonym the table has, and the
// official word each one stands for: a reader learns which plurals work.
func TestReadmeNamesEverySynonym(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "- Plain synonyms:") {
			line = l
		}
	}
	if line == "" {
		t.Fatal("README.md has no line on synonyms")
	}
	var spans []string
	for _, m := range inlineSpan.FindAllStringSubmatch(line, -1) {
		spans = append(spans, m[1])
	}
	for syn, word := range synonyms {
		if !slices.Contains(spans, syn) {
			t.Errorf("the README line on synonyms does not name `%s`", syn)
		}
		if len(syn) == 2 && !slices.Contains(spans, word) {
			t.Errorf("the README line on synonyms does not name `%s`, which `%s` stands for", word, syn)
		}
	}
	for _, s := range spans {
		if _, ok := synonyms[s]; !ok && s != "list" && s != "remove" {
			t.Errorf("the README line on synonyms names `%s`, which is no synonym", s)
		}
	}
}

// adminSpans returns every code span in the string literals of the Go
// files under dir that names a command needing admin rights without sudo
// in front: a hint a person follows must work as typed.
func adminSpans(t *testing.T, dir string) []string {
	t.Helper()
	var bad []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			for _, m := range inlineSpan.FindAllStringSubmatch(text, -1) {
				if args, sudo := startArgs(m[1]); args != nil && !sudo {
					// config set with a setting and no value prints the
					// values it takes, here, and needs no rights.
					if len(args) <= 3 && slices.Equal(args[:min(2, len(args))], []string{"config", "set"}) {
						continue
					}
					if s := root.scan(args); s.leaf != nil && tier.AdminOf(s.leaf.Key) {
						bad = append(bad, path+": "+m[1])
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return bad
}

// Every hint, fix and message in the code that names a command needing
// admin rights writes sudo in front of it.
func TestHintsWriteSudoForAdminCommands(t *testing.T) {
	for _, dir := range []string{"../../cmd", "../../internal"} {
		for _, b := range adminSpans(t, dir) {
			t.Errorf("%s needs admin rights: write it with sudo", b)
		}
	}
}

func TestStartArgsReadsSudo(t *testing.T) {
	for in, want := range map[string]struct {
		args string
		sudo bool
		ok   bool
	}{
		"zoyya status":               {"status", false, true},
		"sudo zoyya service install": {"service install", true, true},
		"sudo service install":       {"", false, false},
		"zoyya":                      {"", false, true},
		"status":                     {"", false, false},
	} {
		args, sudo := startArgs(in)
		if (args != nil) != want.ok || strings.Join(args, " ") != want.args || sudo != want.sudo {
			t.Errorf("%q: %q, sudo %v", in, args, sudo)
		}
	}
}

// startArgs reads a command as a person types it: the words after zoyya,
// and whether sudo comes first. args is nil when it is no zoyya command.
func startArgs(line string) (args []string, sudo bool) {
	f := strings.Fields(line)
	if len(f) > 0 && f[0] == "sudo" {
		sudo, f = true, f[1:]
	}
	if len(f) == 0 || f[0] != "zoyya" {
		return nil, false
	}
	return f[1:], sudo
}

// readmeNumber finds a dotted number and the mark of a zoyya release in
// front of it: v0.1.2, zoyya_0.1.2_amd64.deb or zoyya-0.1.2-1.
var readmeNumber = regexp.MustCompile(`(\bv|zoyya[_-])?([0-9]+(?:\.[0-9]+)+)`)

// staleReleases returns each release named in text that is not newest. A
// number of three parts is a release when it has a mark in front. Without
// one it is a release below 1.0.0, and from 1.0.0 on only on a line that
// names Zoyya, so Go 1.27.5 or kernel 6.12.3 on another line is not one.
func staleReleases(text, newest string) []string {
	var stale []string
	for _, line := range strings.Split(text, "\n") {
		named := strings.Contains(strings.ToLower(line), "zoyya")
		for _, m := range readmeNumber.FindAllStringSubmatchIndex(line, -1) {
			v, marked := line[m[4]:m[5]], m[2] >= 0
			if strings.Count(v, ".") != 2 || v == newest {
				continue // an address or a version of two parts, or the newest release
			}
			if !marked {
				if m[4] > 0 && strings.ContainsRune(".v", rune(line[m[4]-1])) {
					continue // the end of another word
				}
				if !strings.HasPrefix(v, "0.") && !named {
					continue
				}
			}
			stale = append(stale, v)
		}
	}
	return stale
}

func TestStaleReleasesFindsEveryForm(t *testing.T) {
	for _, form := range []string{"**v%s, Linux.**", "./zoyya_%s_amd64.deb", "./zoyya-%s-1.x86_64.rpm", "release %s ships"} {
		if got := staleReleases(fmt.Sprintf(form, "0.1.1"), "0.1.2"); !slices.Equal(got, []string{"0.1.1"}) {
			t.Errorf("%q with 0.1.1: %q, want [0.1.1]", form, got)
		}
		if got := staleReleases(fmt.Sprintf(form, "0.1.2"), "0.1.2"); got != nil {
			t.Errorf("%q with 0.1.2: %q, want none", form, got)
		}
	}
	// From 1.0.0 on, a bare number counts on a line that names Zoyya.
	for _, form := range []string{"Zoyya %s runs on Linux.", "`zoyya version` prints %s", "Go 1.27.5\n\nzoyyad %s"} {
		if got := staleReleases(fmt.Sprintf(form, "1.0.0"), "1.1.0"); !slices.Equal(got, []string{"1.0.0"}) {
			t.Errorf("%q with 1.0.0: %q, want [1.0.0]", form, got)
		}
		if got := staleReleases(fmt.Sprintf(form, "1.1.0"), "1.1.0"); got != nil {
			t.Errorf("%q with 1.1.0: %q, want none", form, got)
		}
	}
	for _, text := range []string{"Go 1.27.5", "kernel 5.15 and 6.1", "Ubuntu 24.04", "Python 3.12",
		"zoyya lets 127.0.0.0/8 and 0.0.0.0 pass", "zoyya on Ubuntu 24.04"} {
		if got := staleReleases(text, "0.1.2"); got != nil {
			t.Errorf("%q: %q, want none", text, got)
		}
	}
}

// Every release number in the README is the newest release of the
// changelog: the status line and the install lines move together.
func TestReadmeNamesTheNewestRelease(t *testing.T) {
	cl, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	newest := regexp.MustCompile(`(?m)^## v([0-9]+\.[0-9]+\.[0-9]+)$`).FindSubmatch(cl)
	if newest == nil {
		t.Fatal("CHANGELOG.md has no release section")
	}
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), string(newest[1])) {
		t.Errorf("README.md does not name the newest release %s", newest[1])
	}
	for _, v := range staleReleases(string(b), string(newest[1])) {
		t.Errorf("README.md names %s; the newest release is %s", v, newest[1])
	}
}

// Every part that is not built names a release after the newest one in the
// changelog, so the agent field `release` never promises a part that a
// published release lacks. It fails when a release catches up with a promise.
// A release candidate vX.Y.Z-rc.N counts as release vX.Y.Z: what it lacks,
// the final vX.Y.Z lacks too.
func TestNotBuiltPartsNameALaterRelease(t *testing.T) {
	cl, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## (v[0-9]+\.[0-9]+\.[0-9]+)(?:-rc\.[0-9]+)?$`).FindSubmatch(cl)
	if m == nil {
		t.Fatal("CHANGELOG.md has no release section")
	}
	newest := string(m[1])
	later := func(what, release string) {
		if compareRelease(release, newest) <= 0 {
			t.Errorf("%s is not built and names %q; the newest release is %s", what, release, newest)
		}
	}
	for _, l := range Leaves() {
		if _, ok := handlers[l.Key]; !ok {
			later(l.Command(), l.Release)
		}
	}
	for _, mode := range []rules.Mode{rules.ModeSilentDeny, rules.ModeBlockAll, rules.ModeAsk} {
		if r := config.ModeRelease(mode); r != "" {
			later("mode "+string(mode), r)
		}
	}
}

// compareRelease compares two release numbers of the form vX.Y.Z.
func compareRelease(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := range 3 {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x - y
		}
	}
	return 0
}

// The agent skill tells an agent what to run, so every command it names
// before its section "Coming soon" must be built: an agent that follows it
// never gets NOT_BUILT. The section names the rest.
func TestSkillNamesOnlyBuiltCommands(t *testing.T) {
	b, err := os.ReadFile("../../skills/zoyya/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	built, soon, ok := strings.Cut(string(b), "\n## Coming soon\n")
	if !ok {
		t.Fatal("the skill has no section \"## Coming soon\"")
	}
	check := func(text string, wantBuilt bool) {
		for _, c := range commandSpans(text) {
			l, ok := leafOf(c)
			if !ok {
				continue // TestDocsNameOnlyRealCommands reports it
			}
			if _, has := handlers[l.Key]; has != wantBuilt {
				t.Errorf("the skill names %q (%s) where built=%v, but built=%v", c, l.Command(), wantBuilt, has)
			}
		}
	}
	check(built, true)
	check(soon, false)
}

// The skill sends an agent to no flag that answers NOT_BUILT: before its
// section "Coming soon" it does not name --denied. Drop this test in the
// change that builds the flag.
func TestSkillDoesNotUseDenied(t *testing.T) {
	b, err := os.ReadFile("../../skills/zoyya/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	before, soon, _ := strings.Cut(string(b), "\n## Coming soon\n")
	if strings.Contains(before, "--denied") || !strings.Contains(soon, "`--denied`") {
		t.Error("the skill must name --denied under Coming soon only")
	}
}

// leafOf is the command a span runs, when it names one.
func leafOf(span string) (Leaf, bool) {
	fields := strings.Fields(span)
	if len(fields) < 2 || fields[0] != "zoyya" {
		return Leaf{}, false
	}
	for _, l := range Leaves() {
		if len(fields)-1 >= len(l.Path) && slices.Equal(fields[1:1+len(l.Path)], l.Path) {
			return l, true
		}
	}
	return Leaf{}, false
}
