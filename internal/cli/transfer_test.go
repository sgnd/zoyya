package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// export writes the local rules in the order of the file, with their ids
// and their state, as rules.toml; the order in which they win does not
// change it.
func TestExportWritesTheLocalRulesInFileOrder(t *testing.T) {
	off := api.RuleData{Number: 1, Origin: "local", ID: "r-0000000a", State: "off",
		Fields: []rules.Field{{Name: "host", Value: "a.example"}, {Name: "action", Value: "allow"}}}
	d := okData(api.RuleListData{Mode: "silent-allow", Rules: []api.RuleData{denyCurl(2), off}})
	path := filepath.Join(t.TempDir(), "rules.toml")
	r := runWith(t, d, true, caller.Person, "export", path)
	if r.code != 0 || r.stdout != "2 rule(s) written to "+path+"\n" {
		t.Fatalf("exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	var a api.RuleListArgs
	_ = json.Unmarshal(d.reqs[0].Args, &a)
	if d.reqs[0].Command != "rule list" || a.Kind != "user" {
		t.Fatalf("asked %s %+v", d.reqs[0].Command, a)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "[[rule]]\nid = \"r-0000000a\"\nhost = \"a.example\"\naction = \"allow\"\nenabled = false\n\n" +
		"[[rule]]\nprogram = \"curl\"\nhost = \"tracker.example\"\naction = \"deny\"\n"
	if string(b) != want {
		t.Fatalf("file %q", b)
	}
	// Windows has no Unix permission bits: os.Stat reports -rw-rw-rw- for any
	// writable file, so the 0600 check means something only on Unix.
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// export never writes over a file, and refuses what is not built.
func TestExportRefuses(t *testing.T) {
	dir := t.TempDir()
	there := filepath.Join(dir, "there.toml")
	if err := os.WriteFile(there, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		code string
	}{
		{[]string{"export", there}, "USAGE"},
		{[]string{"export", filepath.Join(dir, "a"), "--only", "settings"}, "NOT_BUILT"},
		{[]string{"export", filepath.Join(dir, "b"), "--kind", "default"}, "NOT_BUILT"},
		{[]string{"export", filepath.Join(dir, "c"), "--kind", "bogus"}, "USAGE"},
		{[]string{"export"}, "USAGE"},
	} {
		d := okData(api.RuleListData{Rules: []api.RuleData{denyCurl(1)}})
		e := jsonOf(t, runWith(t, d, false, caller.Person, c.args...))
		if e.Error == nil || e.Error.Code != c.code {
			t.Errorf("%v: %+v", c.args, e.Error)
		}
	}
	if b, _ := os.ReadFile(there); string(b) != "keep" {
		t.Fatal("export wrote over a file")
	}
}

// import reads the file itself, sends each rule as the fields of rule
// create, and names what it skipped.
func TestImportSendsTheRulesAndNamesTheSkipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.lsrules")
	file := `{"rules": [
	  {"action": "deny", "process": "/usr/bin/curl", "remote-hosts": "a.example"},
	  {"action": "allow", "process": "/usr/bin/ssh", "direction": "incoming"}
	]}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	rd := api.RuleData{Number: 3, Origin: "local", ID: "r-00000003", State: "on",
		Fields: []rules.Field{{Name: "program", Value: "/usr/bin/curl"}, {Name: "host", Value: "a.example"}, {Name: "action", Value: "deny"}}}
	d := okData(api.ImportData{RuleWriteData: api.RuleWriteData{Rules: []api.RuleData{rd}, Changed: true,
		Undo: []string{"sudo zoyya rule remove r-00000003"}}})
	r := runWith(t, d, true, caller.Person, "import", path, "--format", "lsrules")
	want := "rule 3 imported: --program /usr/bin/curl --host a.example --action deny\n" +
		"to undo it: sudo zoyya rule remove r-00000003\n"
	if r.code != 0 || r.stdout != want || !strings.Contains(r.stderr, "skipped rule 2: incoming connections: Coming soon") {
		t.Fatalf("exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	var a api.ImportArgs
	_ = json.Unmarshal(d.reqs[0].Args, &a)
	wantRules := []api.ImportRule{{Fields: map[string]string{"program": "/usr/bin/curl", "host": "a.example", "match": "exact",
		"action": "deny", "direction": "outgoing"}}}
	if d.reqs[0].Command != "import" || a.Format != "lsrules" || !reflect.DeepEqual(a.Rules, wantRules) {
		t.Fatalf("sent %s %+v", d.reqs[0].Command, a)
	}
}

// A file that cannot be read as the format named is refused before zoyyad
// is asked.
func TestImportRefusesBeforeAsking(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		code string
	}{
		{[]string{"import", bad, "--format", "lulu"}, "RULE_INVALID"},
		{[]string{"import", bad, "--format", "csv"}, "USAGE"},
		{[]string{"import", filepath.Join(dir, "missing")}, "USAGE"},
		{[]string{"import", bad, "--only", "settings"}, "NOT_BUILT"},
	} {
		d := okData(nil)
		e := jsonOf(t, runWith(t, d, false, caller.Person, c.args...))
		if e.Error == nil || e.Error.Code != c.code || len(d.reqs) != 0 {
			t.Errorf("%v: %+v, %d request(s)", c.args, e.Error, len(d.reqs))
		}
	}
}

// The import command `config show` prints for a held hand edit sends the
// name of the file and none of its content. A file of the same name
// elsewhere is an import of its rules.
func TestImportOfTheHeldFileSendsOnlyItsName(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	own, other := filepath.Join(dir, "rules.toml"), filepath.Join(t.TempDir(), "rules.toml")
	if err := os.WriteFile(other, []byte("[[rule]]\nhost = \"a.example\"\naction = \"deny\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		var data any = config.ShowData{Files: []config.FileState{{Name: "rules.toml", From: "file",
			Held: []string{"mode silent-allow"}, Import: "sudo zoyya import " + own}}}
		if req.Command == "import" {
			data = api.ImportData{Held: []string{"mode silent-allow"}, RuleWriteData: api.RuleWriteData{Changed: true,
				Rules: []api.RuleData{}, Undo: []string{"sudo zoyya config set mode silent-deny"}}}
		}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: data}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "import", own)
	want := "held part of rules.toml applied: mode silent-allow\nto undo it: sudo zoyya config set mode silent-deny\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d %q %q", r.code, r.stdout, r.stderr)
	}
	sent := func() (a api.ImportArgs) {
		last := d.reqs[len(d.reqs)-1]
		if last.Command != "import" {
			t.Fatalf("asked %s last", last.Command)
		}
		if err := json.Unmarshal(last.Args, &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := sent(); a.Held != "rules.toml" || a.Format != "" || len(a.Rules) != 0 {
		t.Fatalf("sent %+v", a)
	}
	if r := runWith(t, d, true, caller.Person, "import", other); r.code != 0 {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
	if a := sent(); a.Held != "" || len(a.Rules) != 1 {
		t.Fatalf("a file elsewhere sent %+v", a)
	}
}

// An import that set a strict mode says what `config set mode` says: when
// block-all goes back, what the mode cuts and its warnings. It also names
// what no command undoes.
func TestImportOfAHeldModeSaysWhatItCuts(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "rules.toml")
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		var data any = config.ShowData{Files: []config.FileState{{Name: "rules.toml", Held: []string{"the whole edit"}, Import: "sudo zoyya import " + own}}}
		if req.Command == "import" {
			data = api.ImportData{Held: []string{"the whole edit"}, NoUndo: []string{"mode ask: Coming soon"},
				RuleWriteData: api.RuleWriteData{Changed: true, Rules: []api.RuleData{}, Undo: []string{}},
				Waits:         &api.ModeWait{To: "silent-allow"},
				Strict:        &api.StrictData{Cuts: []string{"every new outgoing connection"}, Session: api.SessionData{Way: "local"}, Warnings: []string{"keep a console at hand"}}}
		}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: data}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "import", own)
	for _, p := range []string{"no command undoes: mode ask: Coming soon\n", "block-all goes back to silent-allow", "cuts: every new outgoing connection\n", "warning: keep a console at hand\n"} {
		if !strings.Contains(r.stdout, p) {
			t.Errorf("no %q in\n%s", p, r.stdout)
		}
	}
}
