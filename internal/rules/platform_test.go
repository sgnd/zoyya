package rules

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The rule engine must build and behave the same on every platform: no
// operating system package, no cgo, no file that only one platform builds.
func TestPackageHasNoPlatformCode(t *testing.T) {
	forbidden := map[string]bool{"os": true, "os/exec": true, "os/user": true, "os/signal": true, "syscall": true, "unsafe": true, "C": true, "plugin": true, "net": true, "net/http": true}
	platformSuffixes := []string{"linux", "darwin", "windows", "freebsd", "openbsd", "netbsd", "unix", "amd64", "arm64", "arm", "386", "cgo"}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		stem := strings.TrimSuffix(name, ".go")
		for _, suffix := range platformSuffixes {
			if strings.HasSuffix(stem, "_"+suffix) {
				t.Errorf("%s: a file for one platform", name)
			}
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(line, "//go:build") || strings.HasPrefix(line, "// +build") || strings.HasPrefix(line, "//go:linkname") {
				t.Errorf("%s: %q makes the file depend on the platform", name, line)
			}
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if forbidden[path] || strings.HasPrefix(path, "golang.org/x/sys") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	if checked < 8 {
		t.Fatalf("looked at %d source files; the test is not reading the package", checked)
	}
}
