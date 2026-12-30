package out

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"testing"
)

// writtenSet is the error code set, written down by hand, code by code, with
// the exit code each one has. The catalog must equal it plus extraCodes.
var writtenSet = map[string]int{
	"CANCELLED": 1,
	"USAGE":     2, "RULE_INVALID": 2, "LIST_INVALID": 2, "PROGRAM_INVALID": 2,
	"PLATFORM_UNSUPPORTED": 2, "NOTIFICATION_UNSUPPORTED": 2, "CONFIG_INVALID": 2, "AUDIT_INVALID": 2,
	"MANAGED_INVALID": 2,
	"RULE_NOT_FOUND":  3, "PROFILE_NOT_FOUND": 3, "REQUEST_NOT_FOUND": 3,
	"CONNECTION_NOT_FOUND": 3, "HOSTLIST_NOT_FOUND": 3, "GROUP_NOT_FOUND": 3, "SENSOR_MISSING": 3, "SERVICE_MISSING": 3,
	"SERVICE_UNREACHABLE": 4, "LIST_UNREACHABLE": 4, "MANAGED_UNREACHABLE": 4,
	"SERVICE_DENIED": 5, "LIST_FAILED": 5, "LOG_FAILED": 5, "LOCKOUT_DENIED": 5,
	"ADMIN_REQUIRED": 6, "NEEDS_PERSON": 6, "PROTECTED_TARGET": 6,
	"POLICY_BLOCKED": 6, "SAFETY_SETTING": 6, "CONFIRM_REQUIRED": 6, "MANAGED_LOCKED": 6,
	"SERVICE_TIMEOUT": 7, "ROLLBACK_TIMEOUT": 7,
	"RULE_EXISTS": 8, "PROFILE_EXISTS": 8, "RULE_IN_USE": 8, "RULE_CHANGED": 8,
	"MANAGED_OUTDATED": 8,
}

// extraCodes are the codes the skeleton adds to the written set.
var extraCodes = map[string]int{
	"NOT_BUILT":    1, // the command is in the table and has no code behind it yet
	"TIER_MISSING": 1, // no tier check can run: no tier row, or above read tier with nothing that enforces the tier yet
}

func TestCatalogIsTheWrittenCodeSet(t *testing.T) {
	want := map[string]int{}
	for c, n := range writtenSet {
		want[c] = n
	}
	for c, n := range extraCodes {
		want[c] = n
	}
	got := map[string]int{}
	for _, ci := range Catalog() {
		if _, dup := got[string(ci.Code)]; dup {
			t.Errorf("code %s is in the catalog twice", ci.Code)
		}
		got[string(ci.Code)] = ci.Exit
	}
	for c, n := range want {
		if g, ok := got[c]; !ok {
			t.Errorf("code %s is missing from the catalog", c)
		} else if g != n {
			t.Errorf("code %s has exit %d, want %d", c, g, n)
		}
	}
	for c := range got {
		if _, ok := want[c]; !ok {
			t.Errorf("code %s is in the catalog but not in the written set", c)
		}
	}
}

var codeShape = regexp.MustCompile(`^[A-Z]+(_[A-Z]+)+$`)

// The last words of a code say what happened, and that fixes the exit code.
// The codes that are not <SUBJECT>_<OUTCOME> are a short fixed list.
func TestCodesFollowSubjectOutcome(t *testing.T) {
	outcomes := []struct {
		suffix string
		exit   int
	}{
		{"_NOT_FOUND", 3}, {"_MISSING", 3},
		{"_EXISTS", 8}, {"_IN_USE", 8}, {"_CHANGED", 8}, {"_OUTDATED", 8},
		{"_INVALID", 2}, {"_UNSUPPORTED", 2},
		{"_UNREACHABLE", 4},
		{"_DENIED", 5}, {"_FAILED", 5},
		{"_REQUIRED", 6}, {"_LOCKED", 6},
		{"_TIMEOUT", 7},
	}
	// Fixed words: they keep the form of komando's code of the same meaning.
	exceptions := map[string]bool{
		"USAGE": true, "CANCELLED": true, "NEEDS_PERSON": true, "PROTECTED_TARGET": true,
		"POLICY_BLOCKED": true, "SAFETY_SETTING": true, "NOT_BUILT": true, "TIER_MISSING": true,
	}
	for _, ci := range Catalog() {
		c := string(ci.Code)
		if exceptions[c] {
			continue
		}
		if !codeShape.MatchString(c) {
			t.Errorf("%s is not <SUBJECT>_<OUTCOME>", c)
			continue
		}
		matched := false
		for _, o := range outcomes {
			if strings.HasSuffix(c, o.suffix) {
				matched = true
				if ci.Exit != o.exit {
					t.Errorf("%s has exit %d, but %s means exit %d", c, ci.Exit, o.suffix, o.exit)
				}
			}
		}
		if !matched {
			t.Errorf("%s ends in no known outcome word", c)
		}
	}
	for c := range exceptions {
		if _, ok := exitOf[Code(c)]; !ok {
			t.Errorf("exception %s is not a code", c)
		}
	}
}

// A code that is declared and not in the catalog has no exit code.
func TestEveryCodeConstantIsInTheCatalog(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "codes.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Code" {
				continue
			}
			for _, v := range vs.Values {
				lit, ok := v.(*ast.BasicLit)
				if !ok {
					t.Errorf("a code constant is not a string literal")
					continue
				}
				n++
				name := strings.Trim(lit.Value, `"`)
				if _, ok := exitOf[Code(name)]; !ok {
					t.Errorf("constant %s is not in the catalog", name)
				}
			}
		}
	}
	if n != len(Catalog()) {
		t.Errorf("%d code constants, %d catalog rows", n, len(Catalog()))
	}
}

func TestErrfTakesTheExitCodeFromTheCatalog(t *testing.T) {
	for _, ci := range Catalog() {
		if e := Errf(ci.Code, "", "x"); e.Exit != ci.Exit || e.Code != string(ci.Code) {
			t.Errorf("Errf(%s) = %+v, want exit %d", ci.Code, e, ci.Exit)
		}
	}
}
