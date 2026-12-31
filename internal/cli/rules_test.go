package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

func denyCurl(n int) api.RuleData {
	return api.RuleData{Number: n, Origin: "local", State: "on",
		Fields: []rules.Field{{Name: "program", Value: "curl"}, {Name: "host", Value: "tracker.example"}, {Name: "action", Value: "deny"}}}
}

// The flags that are fields of a rule go to zoyyad as fields; the others
// (--dry-run, -o) do not.
func TestRuleCreateSendsTheFieldsAndPrintsTheUndo(t *testing.T) {
	d := okData(api.RuleWriteData{Rules: []api.RuleData{denyCurl(3)}, Changed: true, Undo: []string{"sudo zoyya rule remove 3"}})
	r := runWith(t, d, true, caller.Person, "rule", "create", "--program", "curl", "--host", "tracker.example", "--action", "deny", "-o", "text")
	want := "rule 3 created: --program curl --host tracker.example --action deny\nto undo it: sudo zoyya rule remove 3\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	var a api.RuleChangeArgs
	if err := json.Unmarshal(d.reqs[0].Args, &a); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"program": "curl", "host": "tracker.example", "action": "deny"}; !reflect.DeepEqual(a.Fields, want) || d.reqs[0].DryRun {
		t.Fatalf("args %+v dry %v", a, d.reqs[0].DryRun)
	}
}

func TestRuleWriteDryRunText(t *testing.T) {
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command,
			Data: api.RuleWriteData{Rules: []api.RuleData{denyCurl(1)}, Changed: true, DryRun: true},
			Meta: out.Meta{WouldNeed: []string{"admin rights"}}}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "rule", "remove", "1", "--dry-run")
	want := "rule 1 would be removed: --program curl --host tracker.example --action deny\nwould need: admin rights\n"
	if r.code != 0 || r.stdout != want || !d.reqs[0].DryRun {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
	var a api.RuleRemoveArgs
	_ = json.Unmarshal(d.reqs[0].Args, &a)
	if !reflect.DeepEqual(a.Names, []string{"1"}) {
		t.Fatalf("names %v", a.Names)
	}
}

func TestRuleEditSendsOffAndTheFields(t *testing.T) {
	d := okData(api.RuleWriteData{Rules: []api.RuleData{denyCurl(2)}, Changed: true, Undo: []string{"sudo zoyya rule edit 2 --off false"}})
	r := runWith(t, d, false, caller.Person, "rule", "edit", "2", "--off", "--note", "")
	var a api.RuleChangeArgs
	_ = json.Unmarshal(d.reqs[0].Args, &a)
	if r.code != 0 || a.Name != "2" || !reflect.DeepEqual(a.Fields, map[string]string{"off": "true", "note": ""}) {
		t.Fatalf("exit %d args %+v", r.code, a)
	}
}

func TestRuleCommandsRefuseWhatIsNotBuilt(t *testing.T) {
	for _, args := range [][]string{
		{"rule", "create", "--connection", "12", "--action", "deny"},
		{"rule", "list", "--usage"},
		{"rule", "list", "--kind", "platform"},
	} {
		d := okData(nil)
		e := jsonOf(t, runWith(t, d, false, caller.Person, args...))
		if e.Error == nil || e.Error.Code != "NOT_BUILT" || !strings.HasSuffix(e.Error.Message, ": Coming soon") || len(d.reqs) != 0 {
			t.Errorf("%v: %+v", args, e.Error)
		}
	}
	e := jsonOf(t, runWith(t, okData(nil), false, caller.Person, "rule", "list", "--kind", "block"))
	if e.Error == nil || e.Error.Code != "USAGE" {
		t.Fatalf("--kind block: %+v", e.Error)
	}
}

// --kind is a list, so the comma form its help names works.
func TestRuleListKindTakesCommas(t *testing.T) {
	d := okData(api.RuleListData{Mode: "silent-allow", Rules: []api.RuleData{denyCurl(1)}})
	if r := runWith(t, d, false, caller.Person, "rule", "list", "--kind", "user,user"); r.code != 0 || len(d.reqs) != 1 {
		t.Fatalf("--kind user,user: %+v, %d requests", r, len(d.reqs))
	}
	var a api.RuleListArgs
	if err := json.Unmarshal(d.reqs[0].Args, &a); err != nil || a.Kind != "user" {
		t.Errorf("args %+v, %v; want kind user", a, err)
	}
	for _, command := range [][]string{{"rule", "list"}, {"export", "rules-backup.toml"}} {
		d := okData(nil)
		e := jsonOf(t, runWith(t, d, false, caller.Person, append(command, "--kind", "user,platform")...))
		if e.Error == nil || e.Error.Code != "NOT_BUILT" || len(d.reqs) != 0 {
			t.Errorf("%v --kind user,platform: %+v, want NOT_BUILT", command, e.Error)
		}
	}
}

func TestRuleListText(t *testing.T) {
	off := api.RuleData{Number: 2, Origin: "local", ID: "web", State: "off",
		Fields: []rules.Field{{Name: "host", Value: "github.com"}, {Name: "action", Value: "allow"}, {Name: "note", Value: "a b"}}}
	r := runWith(t, okData(api.RuleListData{Mode: "silent-allow", Rules: []api.RuleData{off, denyCurl(1)}}), true, caller.Person, "rule", "list")
	want := "" +
		"2 (web) [off]  --host github.com --action allow --note \"a b\"\n" +
		"1       --program curl --host tracker.example --action deny\n" +
		"a connection no rule decides: mode silent-allow\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
	r = runWith(t, okData(api.RuleListData{Mode: "silent-allow", Rules: []api.RuleData{}}), true, caller.Person, "rule", "list")
	if r.stdout != "No rules yet: zoyya rule create\na connection no rule decides: mode silent-allow\n" {
		t.Fatalf("%q", r.stdout)
	}
}

// The JSON of rule list, byte for byte: the keys are part of the contract.
func TestRuleListJSONGolden(t *testing.T) {
	r := runWith(t, okData(api.RuleListData{Mode: "silent-allow", Rules: []api.RuleData{denyCurl(1)}}), false, caller.Script, "rule", "list")
	e := jsonOf(t, r)
	checkSnakeKeys(t, e.Data)
	want := `{"mode":"silent-allow","rules":[{"number":1,"origin":"local","fields":[{"name":"program","value":"curl"},` +
		`{"name":"host","value":"tracker.example"},{"name":"action","value":"deny"}],"state":"on"}]}`
	if string(e.Data) != want {
		t.Fatalf("data\n%s\nwant\n%s", e.Data, want)
	}
}

func TestRuleShowText(t *testing.T) {
	d := okData(api.RuleShowData{Rule: denyCurl(1), Why: "it is on and applies in every profile",
		Notes: []rules.Note{{Number: 1, Kind: rules.NoteUnknownProgram, Text: "it denies by program"}}})
	r := runWith(t, d, true, caller.Person, "rule", "show", "1")
	want := "Rule 1\nprogram    curl\nhost       tracker.example\naction     deny\n" +
		"state      on: it is on and applies in every profile\nnote       it denies by program\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
}

// rule check FILE reads the file itself: zoyyad is not asked.
func TestRuleCheckOfAFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "rules.toml")
	if err := os.WriteFile(good, []byte("[[rule]]\nprogram = \"curl\"\naction = \"deny\"\n\n[[rule]]\nhost = \"example.com\"\naction = \"allow\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := okData(nil)
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	r := runAt(t, d, now, "rule", "check", good, "-o", "text")
	if r.code != 0 || len(d.reqs) != 0 || !strings.HasPrefix(r.stdout, "rule 1: it denies by program") ||
		!strings.HasSuffix(r.stdout, "2 rule(s) checked, 1 note(s)\n") {
		t.Fatalf("exit %d %q, %d requests", r.code, r.stdout, len(d.reqs))
	}
	bad := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(bad, []byte("[[rule]]\nprogram = \"curl\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := jsonOf(t, runAt(t, d, now, "rule", "check", bad))
	if e.Error == nil || e.Error.Code != "RULE_INVALID" || !strings.Contains(e.Error.Message, "action") {
		t.Fatalf("bad file: %+v", e.Error)
	}
	e = jsonOf(t, runAt(t, d, now, "rule", "check", filepath.Join(dir, "none.toml")))
	if e.Error == nil || e.Error.Code != "USAGE" {
		t.Fatalf("missing file: %+v", e.Error)
	}
}

func TestRuleCheckOfTheRulesInForce(t *testing.T) {
	d := okData(api.RuleCheckData{Rules: 4, Notes: []api.RuleNote{{Origin: "local", Note: rules.Note{Number: 4, Kind: rules.NoteEnded, Text: "its end time has passed, so it no longer applies"}}}})
	r := runWith(t, d, true, caller.Person, "rule", "check")
	want := "rule 4: its end time has passed, so it no longer applies\n  remove it with: sudo zoyya rule remove 4\n4 rule(s) checked, 1 note(s)\n"
	if r.code != 0 || r.stdout != want || d.reqs[0].Command != "rule check" {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
}

// A command that needs admin rights says so with the whole command line,
// sudo in front, each word quoted for a shell.
func TestAdminRequiredRepeatsTheCommandWithSudo(t *testing.T) {
	d := refuses(out.AdminRequired, "rule create changes the firewall and needs admin rights", "run it again with sudo")
	r := runWith(t, d, true, caller.Person, "rule", "create", "--program", "my app", "--action", "deny")
	want := "hint: run it again with sudo: sudo zoyya rule create --program 'my app' --action deny\n"
	if r.code != out.ExitApproval || !strings.HasSuffix(r.stderr, want) {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
}
