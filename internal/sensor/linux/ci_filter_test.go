package linux

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// queueHelpers are the helpers that need nfnetlink_queue: a privileged
// test that calls one runs only where the kernel has it.
var queueHelpers = map[string]bool{
	"startFlows": true, "requireQueue": true, "queueSensor": true, "deciderSensor": true,
	"sinkSensor": true, "accountsSensor": true,
}

// Every privileged test that needs the queue runs in the jobs "queue on
// kernel …", whose -run filter names the tests: a new one the filter
// misses would run on the runner only, and on no tested kernel.
func TestTheQueueJobsRunEveryQueueTest(t *testing.T) {
	b, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, job, ok := strings.Cut(string(b), "\n  kernel-queue:\n")
	if !ok {
		t.Fatal("ci.yml has no job kernel-queue")
	}
	m := regexp.MustCompile(`-run '([^']+)'`).FindStringSubmatch(job)
	if m == nil {
		t.Fatal("the job kernel-queue has no -run filter")
	}
	filter := regexp.MustCompile(m[1])
	files, err := filepath.Glob("*_privileged_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var missed []string
	found := 0
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			needs := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && queueHelpers[id.Name] {
						needs = true
					}
				}
				return !needs
			})
			if !needs {
				continue
			}
			found++
			if !filter.MatchString(fn.Name.Name) {
				missed = append(missed, fn.Name.Name)
			}
		}
	}
	if found == 0 {
		t.Fatal("no privileged test calls a queue helper: the check reads nothing")
	}
	if len(missed) > 0 {
		t.Errorf("the queue jobs' -run filter %q misses %s", m[1], strings.Join(missed, ", "))
	}
}
