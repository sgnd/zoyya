package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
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
	var bad []string
	for _, c := range found {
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
	for _, want := range []string{"../../README.md", "../../AGENTS.md"} {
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
		docs = append(docs, l.Short)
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
				folders = append(folders, strings.TrimPrefix(d, "../../"))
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
