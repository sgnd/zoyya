package cli

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

type result struct {
	code   int
	stdout string
	stderr string
}

// run calls Run as a person at a terminal (terminal true) or as a program
// that reads a pipe (terminal false).
func run(t *testing.T, terminal bool, args ...string) result {
	t.Helper()
	var o, e bytes.Buffer
	code := Run(args, Env{Stdout: &o, Stderr: &e, Version: "9.9.9", StdoutIsTerminal: terminal})
	return result{code, o.String(), e.String()}
}

type envelope struct {
	OK      bool            `json:"ok"`
	Command string          `json:"command"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code       string `json:"code"`
		Message    string `json:"message"`
		Hint       string `json:"hint"`
		Suggestion string `json:"suggestion"`
	} `json:"error"`
	Meta struct {
		Contract int    `json:"contract"`
		Version  string `json:"version"`
	} `json:"meta"`
}

func decode(t *testing.T, s string) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		t.Fatalf("stdout is not one JSON envelope: %v: %q", err, s)
	}
	return e
}

// Every leaf the table has but no code behind answers a person NOT_BUILT,
// exit 1, with the envelope of the command the caller typed.
func TestEveryUnbuiltLeafAnswersNotBuilt(t *testing.T) {
	built := map[string]bool{"version": true, "schema": true, "status": true, "doctor": true,
		"config show": true, "config get": true, "config set": true,
		"service install": true, "service uninstall": true, "service start": true, "service stop": true, "service read": true,
		"connection list": true, "connection show": true, "connection traffic list": true, "audit list": true, "audit check": true,
		"rule create": true, "rule edit": true, "rule list": true, "rule show": true, "rule remove": true, "rule check": true,
		"export": true, "import": true, "agent skill install": true, "agent skill uninstall": true,
		"service management add": true, "service management remove": true, "service management show": true,
		"service management status": true, "service management update": true, "service management check": true}
	n := 0
	for _, l := range Leaves() {
		if built[l.Command()] {
			continue
		}
		n++
		r := runWith(t, nil, false, caller.Person, append(append([]string{}, l.Path...), "somename")...)
		if r.code != 1 {
			t.Errorf("%q exit = %d, want 1", l.Command(), r.code)
		}
		e := decode(t, r.stdout)
		if e.OK || e.Error == nil || e.Error.Code != "NOT_BUILT" {
			t.Errorf("%q envelope = %+v, want error NOT_BUILT", l.Command(), e)
			continue
		}
		if e.Command != l.Command() {
			t.Errorf("%q command = %q", l.Command(), e.Command)
		}
		// The message says Coming soon; the hint says what to do, once.
		if e.Error.Message != l.Command()+": Coming soon" || strings.Contains(e.Error.Hint, "Coming soon") {
			t.Errorf("%q message %q, hint %q; want Coming soon in the message only", l.Command(), e.Error.Message, e.Error.Hint)
		}
		if e.Meta.Contract != 1 || e.Meta.Version != "9.9.9" {
			t.Errorf("%q meta = %+v", l.Command(), e.Meta)
		}
		if r.stderr != "" {
			t.Errorf("%q wrote to stderr in JSON mode: %q", l.Command(), r.stderr)
		}
	}
	if n != 39 {
		t.Fatalf("%d unbuilt leaves ran, want 39", n)
	}
}

// A person-only command that is not built answers NEEDS_PERSON to the callers
// zoyyad stops once it is built: an agent, and one that may be an agent. A
// person and a script, which zoyyad offers the person check, get NOT_BUILT.
// A dry run changes nothing, so it is not stopped, and neither is a command
// an agent may run. Only a caller that is an agent for certain is told to
// tell the person: on Windows a person is an unknown caller.
func TestAPersonOnlyLeafStopsBeforeNotBuilt(t *testing.T) {
	personOnly := []string{"request allow", "request deny", "request shell", "rule group add", "rule group remove",
		"profile remove", "profile network remove"}
	for _, tt := range []struct {
		who  caller.Kind
		want []string
		hint string
	}{
		{caller.Agent, personOnly, "tell the person"},
		{caller.Unknown, personOnly, "nobody can run it yet"},
		{caller.Script, nil, ""},
		{caller.Person, nil, ""},
	} {
		who := tt.who
		var stopped []string
		for _, l := range Leaves() {
			if _, built := handlers[l.Key]; built {
				continue
			}
			args := append(append([]string{}, l.Path...), "somename")
			r := runWith(t, nil, false, who, args...)
			e := decode(t, r.stdout)
			if e.Error == nil {
				t.Errorf("caller %v, %q: %+v, want an error", who, l.Command(), r)
				continue
			}
			if e.Error.Code != "NEEDS_PERSON" {
				if e.Error.Code != "NOT_BUILT" || r.code != out.ExitError {
					t.Errorf("caller %v, %q: exit %d, %+v, want NOT_BUILT", who, l.Command(), r.code, e.Error)
				}
				continue
			}
			stopped = append(stopped, l.Command())
			if r.code != out.ExitApproval || e.Command != l.Command() ||
				!strings.Contains(e.Error.Message, l.Command()+" is for a person only") ||
				!strings.Contains(e.Error.Message, "Coming soon") || !strings.Contains(e.Error.Hint, tt.hint) ||
				who == caller.Unknown && strings.Contains(e.Error.Hint, "tell the person") {
				t.Errorf("caller %v, %q: exit %d, %+v", who, l.Command(), r.code, e.Error)
			}
			if !l.HasFlag("dry-run") {
				continue
			}
			if e := decode(t, runWith(t, nil, false, who, append(args, "--dry-run")...).stdout); e.Error == nil || e.Error.Code != "NOT_BUILT" {
				t.Errorf("caller %v, %q --dry-run: %+v, want NOT_BUILT", who, l.Command(), e.Error)
			}
		}
		slices.Sort(stopped)
		sorted := slices.Sorted(slices.Values(tt.want))
		if !slices.Equal(stopped, sorted) {
			t.Errorf("caller %v: stopped %v, want %v", who, stopped, sorted)
		}
	}
}

func TestNotBuiltForAPerson(t *testing.T) {
	r := run(t, true, "profile", "list")
	if r.code != 1 || r.stdout != "" {
		t.Fatalf("got %+v", r)
	}
	for _, want := range []string{"NOT_BUILT", "Coming soon", "hint:"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr %q does not contain %q", r.stderr, want)
		}
	}
}

// A real invocation with flags and a name still reaches the command.
func TestARealCommandLineReachesTheCommand(t *testing.T) {
	for _, args := range [][]string{
		{"rule", "create", "--program", "Spotify", "--action", "deny"},
		{"run", "--allow", "github.com", "--", "npm", "install"},
		{"connection", "traffic", "list", "--group", "program", "--since", "1h", "-n", "5"},
		{"rule", "remove", "3", "4", "5", "6", "--yes"},
	} {
		e := decode(t, run(t, false, args...).stdout)
		if !ranCommand(e) {
			t.Errorf("%v: envelope = %+v, want the command to run", args, e)
		}
	}
}

// -o picks the output. JSON by default when piped, text at a terminal.
func TestOutputFlagAndDefault(t *testing.T) {
	// Piped: the envelope.
	if e := decode(t, run(t, false, "version").stdout); !e.OK {
		t.Errorf("piped version = %+v", e)
	}
	// Terminal: plain text.
	r := run(t, true, "version")
	if r.code != 0 || r.stdout != "zoyya 9.9.9\n" || r.stderr != "" {
		t.Errorf("terminal version = %+v", r)
	}
	// -o json at a terminal.
	for _, args := range [][]string{{"-o", "json", "version"}, {"version", "-o", "json"}, {"version", "--output", "json"}, {"version", "--output=json"}, {"version", "-o=json"}} {
		if e := decode(t, run(t, true, args...).stdout); !e.OK || e.Command != "version" {
			t.Errorf("%v: %+v", args, e)
		}
	}
	// -o text when piped.
	if r := run(t, false, "version", "-o", "text"); r.stdout != "zoyya 9.9.9\n" {
		t.Errorf("piped -o text = %+v", r)
	}
}

func TestBadOutputValueIsAUsageError(t *testing.T) {
	for _, args := range [][]string{{"version", "-o", "yaml"}, {"version", "--output=xml"}, {"version", "-o"}} {
		for _, terminal := range []bool{true, false} {
			r := run(t, terminal, args...)
			if r.code != 2 {
				t.Errorf("%v terminal=%v: exit = %d, want 2", args, terminal, r.code)
			}
			if !terminal {
				if e := decode(t, r.stdout); e.Error == nil || e.Error.Code != "USAGE" {
					t.Errorf("%v: %+v", args, e)
				}
			} else if !strings.Contains(r.stderr, "USAGE") {
				t.Errorf("%v: stderr = %q", args, r.stderr)
			}
		}
	}
}

// There is no --json and no --quiet.
func TestNoJSONFlagAndNoQuietFlag(t *testing.T) {
	for _, flag := range []string{"--json", "--quiet", "-q"} {
		r := run(t, false, "rule", "list", flag)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%s: %+v %+v", flag, r, e)
		}
	}
}

// After "--" every word belongs to the program command: -o there is not the output flag.
func TestWordsAfterDoubleDashAreNotFlags(t *testing.T) {
	r := run(t, false, "run", "--allow", "example.com", "--", "curl", "-o", "yaml", "-h")
	e := decode(t, r.stdout)
	if e.Command != "run" || e.Error == nil || e.Error.Code != "NOT_BUILT" {
		t.Errorf("got %+v %+v", r, e)
	}
}

func TestVersionCommand(t *testing.T) {
	e := decode(t, run(t, false, "version").stdout)
	var d struct{ Version string }
	if err := json.Unmarshal(e.Data, &d); err != nil || !e.OK || d.Version != "9.9.9" || e.Command != "version" {
		t.Fatalf("envelope = %+v data = %s", e, e.Data)
	}
}

// There is no --version flag: one job, one command.
func TestThereIsNoVersionFlag(t *testing.T) {
	r := run(t, false, "--version")
	if r.code != 2 {
		t.Errorf("exit = %d, want 2", r.code)
	}
}

// schemaCatalogue is the part of `zoyya schema` the site docs read.
type schemaCatalogue struct {
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Contract     int                `json:"contract"`
	GlobalFlags  []schemaFlagRow    `json:"global_flags"`
	Envelope     map[string]string  `json:"envelope"`
	ExitCodes    map[string]string  `json:"exit_codes"`
	ErrorCodes   []schemaErrorRow   `json:"error_codes"`
	Commands     []schemaCommandRow `json:"commands"`
	RequestLimit struct {
		PerSecond       float64 `json:"per_second"`
		Burst           int     `json:"burst"`
		OpenConnections int     `json:"open_connections"`
		ErrorCode       string  `json:"error_code"`
		Meaning         string  `json:"meaning"`
	} `json:"request_limit"`
}

type schemaFlagRow struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand"`
	Type      string `json:"type"`
	Usage     string `json:"usage"`
}

type schemaErrorRow struct {
	Code string `json:"code"`
	Exit int    `json:"exit"`
}

type schemaCommandRow struct {
	Path     string          `json:"path"`
	Usage    string          `json:"usage"`
	Short    string          `json:"short"`
	Long     string          `json:"long"`
	Example  string          `json:"example"`
	Runnable bool            `json:"runnable"`
	Noun     string          `json:"noun"`
	Area     string          `json:"area"`
	Verb     string          `json:"verb"`
	Flags    []schemaFlagRow `json:"flags"`
	Tier     string          `json:"tier"`
	Admin    bool            `json:"admin"`
	Release  string          `json:"release"`
	Confirm  []struct {
		Tier string `json:"tier"`
		Flag string `json:"flag"`
		When string `json:"when"`
	} `json:"confirm"`
}

func readSchema(t *testing.T) schemaCatalogue {
	t.Helper()
	r := run(t, false, "schema")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s", r.code, r.stdout)
	}
	var d schemaCatalogue
	if err := json.Unmarshal(decode(t, r.stdout).Data, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func flagNames(fs []schemaFlagRow) []string {
	var names []string
	for _, f := range fs {
		names = append(names, f.Name)
	}
	return names
}

func TestSchemaListsEveryCommand(t *testing.T) {
	d := readSchema(t)
	if d.Name != "zoyya" || d.Version != "9.9.9" || d.Contract == 0 {
		t.Errorf("head = %q %q %d", d.Name, d.Version, d.Contract)
	}
	if len(d.Commands) != len(Leaves()) || len(d.Commands) != 72 {
		t.Fatalf("schema has %d commands, table has %d", len(d.Commands), len(Leaves()))
	}
	if got := flagNames(d.GlobalFlags); !slices.Equal(got, globalFlags) {
		t.Errorf("global flags = %v, want %v", got, globalFlags)
	}
	byPath := map[string]int{}
	for i, c := range d.Commands {
		byPath[c.Path] = i
	}
	for _, l := range Leaves() {
		i, ok := byPath["zoyya "+l.Command()]
		if !ok {
			t.Errorf("schema lacks %q", l.Command())
			continue
		}
		c := d.Commands[i]
		want, _ := tier.TierOf(l.Key)
		wantLong := l.Long
		if _, built := handlers[l.Key]; !built {
			wantLong += " Coming soon: this command does not run yet."
		}
		if c.Tier != want.String() || c.Admin != tier.AdminOf(l.Key) || c.Release != l.Release ||
			c.Noun != l.Key.Scope || c.Area != l.Key.Area || c.Verb != l.Key.Verb ||
			c.Short != l.Short || c.Long != wantLong || c.Usage != usageLine(l) || !c.Runnable ||
			c.Example != strings.Join(l.Examples, "\n") {
			t.Errorf("schema row of %q = %+v", l.Command(), c)
		}
		if got := flagNames(c.Flags); !slices.Equal(got, l.Flags) {
			t.Errorf("schema flags of %q = %v, table = %v", l.Command(), got, l.Flags)
		}
		if len(c.Confirm) != len(tier.ConfirmsOf(l.Key)) {
			t.Errorf("schema confirm of %q has %d rows, table %d", l.Command(), len(c.Confirm), len(tier.ConfirmsOf(l.Key)))
		}
	}
	// Spot checks by hand, one per field.
	c := d.Commands[byPath["zoyya rule group create"]]
	if c.Noun != "rule" || c.Area != "group" || c.Verb != "create" || c.Release != "v0.6.0" || c.Tier != "change" || !c.Admin {
		t.Errorf("rule group create = %+v", c)
	}
	c = d.Commands[byPath["zoyya status"]]
	if c.Noun != "" || c.Verb != "status" || c.Release != "v0.1.0" || c.Tier != "read" || c.Admin ||
		c.Usage != "zoyya status [flags]" || c.Example != "zoyya status\nzoyya status -o json" {
		t.Errorf("status = %+v", c)
	}
	c = d.Commands[byPath["zoyya rule create"]]
	if len(c.Confirm) == 0 || c.Confirm[0].Tier != "person" || c.Confirm[0].When == "" {
		t.Errorf("rule create confirm = %+v", c.Confirm)
	}
	c = d.Commands[byPath["zoyya export"]]
	if len(c.Flags) == 0 || c.Flags[0] != (schemaFlagRow{"only", "", "list", "only these parts; separate several with commas: a,b"}) {
		t.Errorf("export flags = %+v", c.Flags)
	}
	if d.GlobalFlags[0] != (schemaFlagRow{"output", "o", "word", "text or json; JSON by default when piped"}) {
		t.Errorf("first global flag = %+v", d.GlobalFlags[0])
	}
	if d.ExitCodes["4"] != "zoyyad does not answer, or a host list cannot be downloaded" {
		t.Errorf("exit 4 = %q", d.ExitCodes["4"])
	}
}

// TestSchemaMatchesTheCode holds the catalogue to the code it comes from:
// every command of the table, every flag of the dictionary and every error
// code declared in internal/out is in `zoyya schema`, and nothing else is.
// The site docs are made from this output, so a miss here is a page that
// drifts from the code.
func TestSchemaMatchesTheCode(t *testing.T) {
	d := readSchema(t)

	var wantCmds, gotCmds []string
	for _, l := range Leaves() {
		wantCmds = append(wantCmds, "zoyya "+l.Command())
	}
	for _, c := range d.Commands {
		gotCmds = append(gotCmds, c.Path)
	}
	sameSet(t, "commands", wantCmds, gotCmds)

	var wantFlags []string
	for _, f := range flagDefs {
		wantFlags = append(wantFlags, f.Name)
	}
	gotFlags := flagNames(d.GlobalFlags)
	for _, c := range d.Commands {
		gotFlags = append(gotFlags, flagNames(c.Flags)...)
	}
	sameSet(t, "flags", wantFlags, gotFlags)

	var gotCodes []string
	for _, e := range d.ErrorCodes {
		gotCodes = append(gotCodes, e.Code)
		if want := out.ExitFor(out.Code(e.Code)); e.Exit != want {
			t.Errorf("exit of %s = %d, want %d", e.Code, e.Exit, want)
		}
	}
	sameSet(t, "error codes", declaredCodes(t), gotCodes)

	var gotExits []string
	for n, meaning := range d.ExitCodes {
		gotExits = append(gotExits, n)
		if meaning == "" {
			t.Errorf("exit %s has no meaning", n)
		}
	}
	sameSet(t, "exit codes", declaredExits(t), gotExits)

	var wantFields, gotFields []string
	for _, typ := range []reflect.Type{reflect.TypeFor[out.Envelope](), reflect.TypeFor[out.Meta]()} {
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if typ.Name() == "Meta" {
				name = "meta." + name
			}
			wantFields = append(wantFields, name)
		}
	}
	for k, v := range d.Envelope {
		gotFields = append(gotFields, k)
		if v == "" {
			t.Errorf("envelope field %s has no meaning", k)
		}
	}
	sameSet(t, "envelope fields", wantFields, gotFields)
}

// The schema states zoyyad's per-account limits, the numbers its defaults
// are made from, and the code of a refusal, so a caller can pace its calls.
func TestSchemaStatesTheRequestLimit(t *testing.T) {
	l := readSchema(t).RequestLimit
	if l.PerSecond != 20 || l.Burst != 40 || l.OpenConnections != 8 {
		t.Errorf("limit %+v, want 20 a second, a burst of 40, 8 open connections", l)
	}
	if l.ErrorCode != string(out.ServiceDenied) || out.ExitFor(out.ServiceDenied) != out.ExitDenied || l.Meaning == "" {
		t.Errorf("refusal %+v", l)
	}
}

// declaredExits reads the value of every Exit constant in internal/out from
// the source, so an exit status added there fails here until the catalogue
// says what it means.
func declaredExits(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "../out/out.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var exits []string
	for _, decl := range f.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			for i, id := range v.Names {
				if !strings.HasPrefix(id.Name, "Exit") || i >= len(v.Values) {
					continue
				}
				lit, ok := v.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("exit constant %s is not a number literal", id.Name)
				}
				exits = append(exits, lit.Value)
			}
		}
	}
	if len(exits) < 9 {
		t.Fatalf("read %d exit constants from internal/out; the reader is broken", len(exits))
	}
	return exits
}

// declaredCodes reads every constant of type Code in internal/out from the
// source, so a code added there and left out of the catalog fails here.
func declaredCodes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../out", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				g, ok := decl.(*ast.GenDecl)
				if !ok || g.Tok != token.CONST {
					continue
				}
				for _, spec := range g.Specs {
					v := spec.(*ast.ValueSpec)
					if id, ok := v.Type.(*ast.Ident); !ok || id.Name != "Code" {
						continue
					}
					for _, val := range v.Values {
						lit, ok := val.(*ast.BasicLit)
						if !ok {
							t.Fatalf("a Code constant that is not a string literal at %v", fset.Position(val.Pos()))
						}
						s, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						codes = append(codes, s)
					}
				}
			}
		}
	}
	if len(codes) < 30 {
		t.Fatalf("read %d codes from internal/out; the reader is broken", len(codes))
	}
	return codes
}

// sameSet fails for each name in one list and not the other.
func sameSet(t *testing.T, what string, code, catalogue []string) {
	t.Helper()
	for _, n := range code {
		if !slices.Contains(catalogue, n) {
			t.Errorf("%s: %q is in the code but not in zoyya schema", what, n)
		}
	}
	for _, n := range catalogue {
		if !slices.Contains(code, n) {
			t.Errorf("%s: %q is in zoyya schema but not in the code", what, n)
		}
	}
}

func TestSchemaForAPerson(t *testing.T) {
	r := run(t, true, "schema")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	if lines := strings.Count(r.stdout, "\n"); lines != 72 {
		t.Errorf("%d lines, want one per command (72)", lines)
	}
	if !strings.Contains(r.stdout, "rule group create") {
		t.Errorf("text schema lacks rule group create: %q", r.stdout)
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	r := run(t, false, "nope")
	e := decode(t, r.stdout)
	if r.code != 2 || e.OK || e.Error == nil || e.Error.Code != "USAGE" {
		t.Fatalf("got %+v %+v", r, e)
	}
	r = run(t, true, "nope")
	if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "unknown command") || !strings.Contains(r.stderr, "hint:") {
		t.Fatalf("person: %+v", r)
	}
}

func TestUnknownWordAnswersWithTheSuggestion(t *testing.T) {
	e := decode(t, run(t, false, "block").stdout)
	if e.Error == nil || e.Error.Suggestion != "zoyya rule create --action deny" || !strings.Contains(e.Error.Hint, "`zoyya rule create --action deny`") {
		t.Fatalf("block: %+v", e.Error)
	}
	r := run(t, true, "watch")
	if r.code != 2 || !strings.Contains(r.stderr, "`zoyya connection list --follow`") {
		t.Errorf("person watch: %+v", r)
	}
}

// -h after "--", or as the value of a flag, is a word for the command, not
// a request for help: the command runs.
func TestHelpFlagAsAValueIsNotHelp(t *testing.T) {
	for _, args := range [][]string{{"rule", "create", "--note", "-h"}, {"rule", "create", "--", "-h"}, {"rule", "create", "--note=x", "--", "--help"}} {
		e := decode(t, run(t, false, args...).stdout)
		// rule create takes no word after "--": its own refusal shows that it ran.
		if !(ranCommand(e) || e.Error != nil && e.Error.Code == "USAGE") || e.Command != "rule create" {
			t.Errorf("%v: envelope = %+v, want the command to run", args, e)
		}
	}
	// The positive case: help as its own flag is help.
	if e := decode(t, run(t, false, "rule", "create", "--note=x", "-h").stdout); !e.OK {
		t.Errorf("rule create --note=x -h: %+v, want help", e)
	}
}

// A flag the command does not have is a usage error that never echoes what
// was typed.
func TestUnknownFlagIsAUsageErrorAndIsNotEchoed(t *testing.T) {
	const secret = "ghp_k3EpTh1sS3cretOut0fTheOutput"
	for _, args := range [][]string{
		{"rule", "list", "--" + secret},
		{"rule", "list", "--token=" + secret},
		{"rule", "list", "-" + secret[:3]},
		{"service", "start", "--limit", "3"}, // a real flag, but not of this command
	} {
		for _, terminal := range []bool{true, false} {
			r := run(t, terminal, args...)
			if r.code != 2 {
				t.Errorf("%v: exit = %d, want 2", args, r.code)
			}
			if strings.Contains(r.stdout+r.stderr, secret) {
				t.Errorf("%v: the typed flag is echoed: %+v", args, r)
			}
			if strings.Contains(r.stdout+r.stderr, "--limit") && args[len(args)-2] != "--limit" {
				t.Errorf("%v: names a flag that was not typed: %+v", args, r)
			}
		}
	}
}

func TestUnknownFlagGetsASuggestion(t *testing.T) {
	e := decode(t, run(t, false, "rule", "list", "--limt").stdout)
	if e.Error == nil || e.Error.Code != "USAGE" || e.Error.Suggestion != "--limit" || !strings.Contains(e.Error.Hint, "`--limit`") {
		t.Fatalf("rule list --limt: %+v", e.Error)
	}
}

func TestAFlagThatNeedsAValueSaysSo(t *testing.T) {
	r := run(t, false, "rule", "list", "--find")
	e := decode(t, r.stdout)
	if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "needs a value") {
		t.Fatalf("got %+v %+v", r, e)
	}
}

func TestHelpForAnUnknownCommandIsAUsageError(t *testing.T) {
	for _, args := range [][]string{{"nope", "--help"}, {"rule", "nope", "-h"}, {"-h", "rule", "group", "nope"}} {
		r := run(t, true, args...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "USAGE") {
			t.Errorf("person %v: %+v", args, r)
		}
		r = run(t, false, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.OK || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("agent %v: %+v %+v", args, r, e)
		}
	}
}

// A word that is not in the table may be a secret typed in the wrong place.
// It is never printed back, on stdout or stderr, in either mode; the
// envelope names only the words that were found in the table.
func TestTypedWordsThatAreNotInTheTableAreNeverEchoed(t *testing.T) {
	const secret = "ghp_k3EpTh1sS3cretOut0fTheOutput"
	tests := []struct {
		args    []string
		command string
	}{
		{[]string{secret}, ""},
		{[]string{"rule", secret}, "rule"},
		{[]string{"rule", "group", secret, "streaming"}, "rule group"},
		{[]string{secret, "--help"}, ""},
		{[]string{"rule", secret, "-h"}, "rule"},
		{[]string{"--token=" + secret}, ""},
		{[]string{"rule", "show", "--note", secret}, ""}, // a flag the command does not have
	}
	for _, tt := range tests {
		for _, terminal := range []bool{false, true} {
			r := run(t, terminal, tt.args...)
			if r.code == 0 {
				t.Errorf("terminal=%v %v: exit 0, want an error", terminal, tt.args)
			}
			if strings.Contains(r.stdout+r.stderr, secret) {
				t.Errorf("terminal=%v %v: the typed word is echoed: %+v", terminal, tt.args, r)
			}
			if !terminal && tt.command != "" {
				if e := decode(t, r.stdout); e.Command != tt.command {
					t.Errorf("%v: command = %q, want %q", tt.args, e.Command, tt.command)
				}
			}
		}
	}
}

// zoyya with no words (spec 2.5): at a terminal with no picker to open it
// shows the help; for an agent or a pipe it runs status. An agent has a
// terminal too, so a detected agent gets status at a terminal. The picker
// itself is in picker_test.go.
func TestNoArgumentsAtATerminalShowHelpAndPipedShowStatus(t *testing.T) {
	r := run(t, true)
	if r.code != 0 || !strings.Contains(r.stdout, "Start here") {
		t.Errorf("terminal: %+v", r)
	}
	r = run(t, false)
	e := decode(t, r.stdout)
	if e.Command != "status" || e.Error == nil || e.Error.Code != "SERVICE_UNREACHABLE" {
		t.Errorf("piped: %+v %+v", r, e)
	}
	e = decode(t, run(t, true, "-o", "json").stdout)
	if e.Command != "status" {
		t.Errorf("terminal with -o json: %+v", e)
	}
	for _, k := range []caller.Kind{caller.Agent, caller.Person, caller.Script, caller.Unknown} {
		var o, errOut bytes.Buffer
		env := Env{Stdout: &o, Stderr: &errOut, StdoutIsTerminal: true, Caller: func() caller.Caller { return caller.Caller{Kind: k} }}
		code := Run(nil, env)
		// status ran: with no daemon wired it says zoyyad does not answer.
		gotStatus := strings.Contains(errOut.String(), "SERVICE_UNREACHABLE")
		if wantStatus := k == caller.Agent; gotStatus != wantStatus || (!wantStatus && (code != 0 || !strings.Contains(o.String(), "Start here"))) {
			t.Errorf("caller kind %v at a terminal: exit %d, stdout %q, stderr %q; want status %v", k, code, o.String(), errOut.String(), wantStatus)
		}
	}
}

// A leaf without a tier would run with no protection, so Run stops it before
// any code behind it runs.
func TestRunStopsALeafWithoutATier(t *testing.T) {
	fake := tier.Key{Verb: "fake"}
	ran := 0
	rt := router{
		tree: buildTree([]Leaf{{Path: []string{"fake"}, Key: fake}}),
		handlers: map[tier.Key]handler{fake: func(call) (Result, *out.Error) {
			ran++
			return Result{Text: "ran\n"}, nil
		}},
	}
	for _, terminal := range []bool{false, true} {
		var stdout, stderr bytes.Buffer
		rt.tierOf = func(tier.Key) (tier.Tier, bool) { return 0, false }
		code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, Version: "9.9.9", StdoutIsTerminal: terminal})
		if code != out.ExitError || ran != 0 {
			t.Fatalf("terminal=%v: exit = %d, handler ran %d times; want exit %d and no run", terminal, code, ran, out.ExitError)
		}
		if !terminal {
			if e := decode(t, stdout.String()); e.OK || e.Error == nil || e.Error.Code != "TIER_MISSING" || e.Command != "fake" {
				t.Errorf("envelope = %+v", e)
			}
		} else if !strings.Contains(stderr.String(), "TIER_MISSING") {
			t.Errorf("stderr = %q", stderr.String())
		}

		// The same leaf with a tier runs.
		stdout.Reset()
		rt.tierOf = func(tier.Key) (tier.Tier, bool) { return tier.TierRead, true }
		if code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, StdoutIsTerminal: terminal}); code != 0 || ran != 1 {
			t.Fatalf("terminal=%v: with a tier exit = %d, ran = %d; want 0 and 1", terminal, code, ran)
		}
		ran = 0
	}
}

// Nothing enforces a tier above read yet. A handler added for a command above
// read tier is not reached: the router refuses the command first.
func TestRunRefusesALeafAboveReadTierThatHasAHandler(t *testing.T) {
	fake := tier.Key{Verb: "fake"}
	for _, tr := range []tier.Tier{tier.TierChange, tier.TierProtected, tier.TierDangerous, tier.TierSafety, tier.TierPerson} {
		ran := 0
		rt := router{
			tree:   buildTree([]Leaf{{Path: []string{"fake"}, Key: fake}}),
			tierOf: func(tier.Key) (tier.Tier, bool) { return tr, true },
			handlers: map[tier.Key]handler{fake: func(call) (Result, *out.Error) {
				ran++
				return Result{Text: "ran\n"}, nil
			}},
		}
		for _, terminal := range []bool{false, true} {
			var stdout, stderr bytes.Buffer
			code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, Version: "9.9.9", StdoutIsTerminal: terminal})
			if code != out.ExitError || ran != 0 {
				t.Fatalf("tier %v terminal=%v: exit = %d, handler ran %d times; want exit %d and no run", tr, terminal, code, ran, out.ExitError)
			}
			if !terminal {
				if e := decode(t, stdout.String()); e.OK || e.Error == nil || e.Error.Code != "TIER_MISSING" || e.Command != "fake" {
					t.Errorf("tier %v: envelope = %+v", tr, e)
				}
			}
		}
	}
}

// Every command that is built is read tier, or a change or person command
// that only asks the daemon, which checks the tier of each call itself, or a
// change command with no case that needs more, whose one need, admin
// rights, the system checks, or which changes only zoyya's own files in the
// caller's home and needs no rights.
func TestEveryHandlerIsReadTierOrCheckedByTheDaemon(t *testing.T) {
	if len(handlers) == 0 {
		t.Fatal("no handlers")
	}
	for k := range handlers {
		got, ok := tier.TierOf(k)
		switch {
		case !ok:
			t.Errorf("handler %+v has no tier row", k)
		case got == tier.TierRead:
			if daemonChecks[k] || systemChecks[k] || ownFiles[k] {
				t.Errorf("%+v is read tier and listed as a command above it", k)
			}
		case daemonChecks[k] && systemChecks[k], ownFiles[k] && (daemonChecks[k] || systemChecks[k]):
			t.Errorf("%+v is in more than one of daemonChecks, systemChecks and ownFiles", k)
		case daemonChecks[k]:
			if got != tier.TierChange && got != tier.TierPerson {
				t.Errorf("handler %+v has tier %v, which the daemon does not check", k, got)
			}
		case systemChecks[k]:
			if got != tier.TierChange || len(tier.ConfirmsOf(k)) > 0 || !tier.AdminOf(k) {
				t.Errorf("handler %+v has tier %v, cases %v and admin %v: the system checks admin rights only",
					k, got, tier.ConfirmsOf(k), tier.AdminOf(k))
			}
		case ownFiles[k]:
			if got != tier.TierChange || len(tier.ConfirmsOf(k)) > 0 || tier.AdminOf(k) {
				t.Errorf("handler %+v has tier %v, cases %v and admin %v: nothing checks a command of ownFiles",
					k, got, tier.ConfirmsOf(k), tier.AdminOf(k))
			}
		default:
			t.Errorf("handler %+v has tier %v and the daemon does not check it", k, got)
		}
	}
	for _, checked := range []map[tier.Key]bool{daemonChecks, systemChecks, ownFiles} {
		for k := range checked {
			if _, ok := handlers[k]; !ok {
				t.Errorf("%+v is in daemonChecks, systemChecks or ownFiles and has no handler", k)
			}
		}
	}
}

// A command the daemon checks is sent to it with nothing held back by the
// command line, but a handler above read tier that the daemon does not
// check still does not run.
func TestDaemonCheckedCommandsRunAndOthersAboveReadDoNot(t *testing.T) {
	fake := tier.Key{Verb: "fake"}
	for _, checked := range []bool{true, false} {
		ran := 0
		rt := router{
			tree:   buildTree([]Leaf{{Path: []string{"fake"}, Key: fake}}),
			tierOf: func(tier.Key) (tier.Tier, bool) { return tier.TierChange, true },
			handlers: map[tier.Key]handler{fake: func(call) (Result, *out.Error) {
				ran++
				return Result{Text: "ran\n"}, nil
			}},
		}
		if checked {
			rt.daemonChecks = map[tier.Key]bool{fake: true}
		}
		var stdout, stderr bytes.Buffer
		code := rt.run([]string{"fake"}, Env{Stdout: &stdout, Stderr: &stderr, StdoutIsTerminal: true})
		if checked && (code != 0 || ran != 1) || !checked && (code != out.ExitError || ran != 0) {
			t.Errorf("checked %v: exit %d, ran %d", checked, code, ran)
		}
	}
}

// A leading "--" names no command: zoyya alone would run status, but this is
// not zoyya alone. The words after it must not be dropped for a status run.
func TestALeadingDoubleDashDoesNotRunStatus(t *testing.T) {
	for _, args := range [][]string{{"--", "request", "allow", "1"}, {"--", "status"}, {"--"}} {
		r := run(t, false, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Command == "status" || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%v: %+v %+v, want a usage error and no status run", args, r, e)
		}
	}
}

// A person's yes is the flag alone: a value would turn "--yes=false" into a yes
// for a check that only looks whether the flag is there.
func TestApprovalFlagsTakeNoValue(t *testing.T) {
	for _, flag := range []string{"--yes=false", "--yes=true", "-y=false", "--allow-dangerous=false", "--reveal=0"} {
		r := run(t, false, "rule", "remove", "3", "4", "5", "6", flag)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Message, "takes no value") {
			t.Errorf("%s: %+v %+v", flag, r, e)
		}
	}
	// The flag alone is accepted, and --off=false still switches a rule on.
	for _, args := range [][]string{
		{"rule", "remove", "3", "4", "5", "6", "--yes"},
		{"rule", "remove", "3", "-y"},
		{"rule", "edit", "12", "--off=false"},
	} {
		if e := decode(t, run(t, false, args...).stdout); !ranCommand(e) {
			t.Errorf("%v: %+v, want the command to run (NOT_BUILT)", args, e)
		}
	}
}

// A terminal says how to print, not who is calling. A person is a caller that
// was detected as one, so a terminal alone never lifts a person row.
func TestATerminalAloneIsNeverAPerson(t *testing.T) {
	as := func(k caller.Kind) func() caller.Caller {
		return func() caller.Caller { return caller.Caller{Kind: k} }
	}
	tests := []struct {
		name string
		env  Env
		want bool
	}{
		{"a terminal and nobody detected", Env{StdoutIsTerminal: true}, false},
		{"a terminal and an agent", Env{StdoutIsTerminal: true, Caller: as(caller.Agent)}, false},
		{"a terminal and a script", Env{StdoutIsTerminal: true, Caller: as(caller.Script)}, false},
		{"a terminal and a caller whose look did not finish", Env{StdoutIsTerminal: true, Caller: as(caller.Unknown)}, false},
		{"no terminal and nobody detected", Env{}, false},
		{"a person, output piped", Env{Caller: as(caller.Person)}, true},
		{"a person at a terminal", Env{StdoutIsTerminal: true, Caller: as(caller.Person)}, true},
	}
	for _, tt := range tests {
		if got := tt.env.IsPerson(); got != tt.want {
			t.Errorf("%s: IsPerson = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// ranCommand says the command ran: it is not built, or it is built and
// asked zoyyad, which these tests do not wire.
func ranCommand(e envelope) bool {
	return e.Error != nil && (e.Error.Code == "NOT_BUILT" || e.Error.Code == "SERVICE_UNREACHABLE")
}
