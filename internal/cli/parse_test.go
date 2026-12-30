package cli

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

// A flag given twice is a usage error: two values would leave the choice to
// whichever code reads them, and a later check could read the other one.
func TestAFlagGivenTwiceIsAUsageError(t *testing.T) {
	for _, args := range [][]string{
		{"rule", "create", "--action", "deny", "--action", "allow"},
		{"rule", "create", "--action=deny", "--action", "allow"},
		{"rule", "list", "-n", "3", "--limit", "4"},
		{"rule", "edit", "12", "--off", "--off=false"},
		{"rule", "remove", "3", "--yes", "-y"},
		{"run", "--allow", "example.com", "--allow", "github.com", "--", "curl", "example.com"},
		{"-o", "json", "rule", "list", "-o", "text"},
		{"rule", "list", "--output=json", "-o", "json"},
	} {
		r := run(t, false, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "given twice") {
			t.Errorf("%v: %+v %+v, want a usage error that says given twice", args, r, e.Error)
		}
	}
}

// A list flag given twice is refused with the form that works, the values
// with commas between them; a flag that takes one value is not.
func TestAListFlagGivenTwiceNamesTheCommaForm(t *testing.T) {
	for _, tt := range []struct {
		args []string
		form string // empty: the error names no comma form
	}{
		{[]string{"run", "--allow", "example.com", "--allow", "github.com", "--", "curl", "example.com"}, "--allow a,b"},
		{[]string{"service", "management", "add", "--admin-key", "main.pub", "--admin-key=backup.pub"}, "--admin-key a,b"},
		{[]string{"rule", "list", "--kind", "user", "--kind", "user"}, "--kind a,b"},
		{[]string{"rule", "create", "--action", "deny", "--action", "allow"}, ""},
		{[]string{"connection", "list", "--group", "program", "--group", "server"}, ""},
	} {
		e := decode(t, run(t, false, tt.args...).stdout)
		if e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "given twice: give it once") {
			t.Errorf("%v: %+v, want a usage error that says give it once", tt.args, e.Error)
			continue
		}
		if comma := strings.Contains(e.Error.Message, "commas"); comma != (tt.form != "") || !strings.Contains(e.Error.Message, tt.form) {
			t.Errorf("%v: message %q, want the form %q", tt.args, e.Error.Message, tt.form)
		}
	}
}

// "--" ends the flags; it is never the value of a flag.
func TestDoubleDashIsNeverAFlagValue(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--allow", "--", "curl", "example.com"},
		{"rule", "list", "--find", "--"},
		{"rule", "list", "-o", "--"},
		{"-o", "--", "status"},
	} {
		r := run(t, false, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "needs a value") {
			t.Errorf("%v: %+v %+v, want a usage error that says needs a value", args, r, e.Error)
		}
	}
}

// Help is the flag alone, like a person's yes: --help=false is not a "no".
func TestHelpTakesNoValue(t *testing.T) {
	for _, args := range [][]string{
		{"rule", "list", "--help=false"},
		{"rule", "list", "-h=x"},
		{"rule", "--help=true"},
		{"--help=false"},
	} {
		r := run(t, false, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "takes no value") {
			t.Errorf("%v: %+v %+v, want a usage error that says takes no value", args, r, e.Error)
		}
	}
}

// The handler gets the values the scan read, not the raw words: a flag is
// read once, by one parser.
func TestTheHandlerGetsTheParsedValues(t *testing.T) {
	fake := tier.Key{Verb: "fake"}
	var got input
	rt := router{
		tree:   buildTree([]Leaf{{Path: []string{"fake"}, Key: fake, Flags: []string{"limit", "find", "off"}}}),
		tierOf: func(tier.Key) (tier.Tier, bool) { return tier.TierRead, true },
		handlers: map[tier.Key]handler{fake: func(c call) (Result, *out.Error) {
			got = c.in
			return Result{}, nil
		}},
	}
	var stdout, stderr bytes.Buffer
	args := []string{"fake", "x", "-n", "5", "--find=a b", "-o", "json", "--off", "y", "--", "cmd", "--limit", "9"}
	if code := rt.run(args, Env{Stdout: &stdout, Stderr: &stderr}); code != 0 {
		t.Fatalf("exit %d: %s", code, stdout.String())
	}
	want := input{
		names:   []string{"x", "y"},
		flags:   map[string]string{"limit": "5", "find": "a b", "off": "true"},
		command: []string{"cmd", "--limit", "9"},
	}
	if !slices.Equal(got.names, want.names) || !maps.Equal(got.flags, want.flags) || !slices.Equal(got.command, want.command) {
		t.Errorf("handler got %+v, want %+v", got, want)
	}
}
