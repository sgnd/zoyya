package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/rules"
)

var (
	// releaseWords finds a release named in text a person reads.
	releaseWords = regexp.MustCompile(`v[0-9]+\.[0-9]|later release|comes in v`)
	// bareRelease is a literal that is only a release number: the value of
	// the JSON release field, which is data and keeps its number.
	bareRelease = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

// releaseLiterals returns every string literal in the Go files under dir
// that names a release inside human text: help, NOT_BUILT messages and
// hints, status text. Work not built yet says Coming soon instead.
func releaseLiterals(t *testing.T, dir string) []string {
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
			if err != nil || bareRelease.MatchString(text) {
				return true
			}
			if releaseWords.MatchString(text) {
				bad = append(bad, path+": "+text)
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

func TestHumanTextNamesNoRelease(t *testing.T) {
	for _, dir := range []string{"../../cmd", "../../internal"} {
		for _, b := range releaseLiterals(t, dir) {
			t.Errorf("%s: say Coming soon, not a release", b)
		}
	}
}

// humanTexts runs every command whose text a person reads and returns
// what each one printed: help for every command, the schema, status in
// each mode, and every NOT_BUILT answer this command line gives itself.
// A text built at run time shows up here though no source string holds it.
func humanTexts(t *testing.T) map[string]string {
	t.Helper()
	t.Chdir(t.TempDir()) // export somename writes a file in the working folder
	got := map[string]string{}
	keep := func(name string, r ran) { got[name] = r.stdout + r.stderr }
	pages := [][]string{{"--help"}, {"schema"}}
	groups := map[string]bool{}
	for _, l := range Leaves() {
		pages = append(pages, append(append([]string{}, l.Path...), "--help"))
		if p := strings.Join(l.Path[:len(l.Path)-1], " "); p != "" && !groups[p] {
			groups[p] = true
			pages = append(pages, append(append([]string{}, l.Path[:len(l.Path)-1]...), "--help"))
		}
		keep(l.Command()+" somename", runWith(t, okData(struct{}{}), true, caller.Person,
			append(append([]string{}, l.Path...), "somename")...))
	}
	for _, args := range pages {
		r := runWith(t, nil, true, caller.Person, args...)
		if r.code != 0 {
			t.Errorf("%q: exit %d, %s", args, r.code, r.stderr)
		}
		keep(strings.Join(args, " "), r)
	}
	for _, m := range []rules.Mode{rules.ModeSilentAllow, rules.ModeSilentDeny, rules.ModeAsk, rules.ModeBlockAll} {
		d := statusAnswer()
		d.Mode, d.ModeSet = string(m), string(m)
		keep("status, mode "+string(m), runWith(t, okData(d), true, caller.Person, "status"))
	}
	keep("connection list --denied", runWith(t, okData(struct{}{}), true, caller.Person, "connection", "list", "--denied"))
	m, _ := machine(t, true)
	keep("service read --debug dns", runService(t, m, nil, true, "service", "read", "--debug", "dns"))
	return got
}

func TestRenderedHumanTextNamesNoRelease(t *testing.T) {
	for name, text := range humanTexts(t) {
		if m := releaseWords.FindString(text); m != "" {
			t.Errorf("%s names a release (%q): say Coming soon\n%s", name, m, text)
		}
	}
}
