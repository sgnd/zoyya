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

// The text a person reads at run time also names no release: every help
// page and the schema's text output. The JSON release field is data.
func TestHelpAndSchemaTextNameNoRelease(t *testing.T) {
	pages := [][]string{{"--help"}, {"schema"}}
	for _, l := range Leaves() {
		pages = append(pages, append(append([]string{}, l.Path...), "--help"))
	}
	for _, args := range pages {
		r := run(t, true, args...)
		if r.code != 0 {
			t.Errorf("%q: %+v", args, r)
			continue
		}
		if m := releaseWords.FindString(r.stdout + r.stderr); m != "" {
			t.Errorf("%q names a release (%q): say Coming soon", args, m)
		}
	}
}
