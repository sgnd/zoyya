package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// daemonStub answers each request with the function it was made from and
// keeps the requests it got.
type daemonStub struct {
	reqs   []api.Request
	answer func(api.Request) (api.Response, error)
}

func (d *daemonStub) Do(_ context.Context, req api.Request) (api.Response, error) {
	d.reqs = append(d.reqs, req)
	return d.answer(req)
}

func okData(data any) *daemonStub {
	return &daemonStub{answer: func(req api.Request) (api.Response, error) {
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: data}}, nil
	}}
}

func refuses(code out.Code, message, hint string) *daemonStub {
	return &daemonStub{answer: func(req api.Request) (api.Response, error) {
		return api.Response{ID: req.ID, Envelope: out.Envelope{Command: req.Command,
			Error: &out.Error{Code: string(code), Message: message, Hint: hint}}}, nil
	}}
}

func down(err error) *daemonStub {
	return &daemonStub{answer: func(api.Request) (api.Response, error) { return api.Response{}, err }}
}

type ran struct {
	code           int
	stdout, stderr string
}

// runWith runs args against the stub, as a person at a terminal or a program
// that reads a pipe, and as the caller says.
func runWith(t *testing.T, d *daemonStub, terminal bool, who caller.Kind, args ...string) ran {
	t.Helper()
	var o, e bytes.Buffer
	env := Env{Stdout: &o, Stderr: &e, Version: "9.9.9", StdoutIsTerminal: terminal,
		Caller: func() caller.Caller { return caller.Caller{Kind: who} }}
	if d != nil {
		env.Daemon = d.Do
	}
	code := Run(args, env)
	return ran{code, o.String(), e.String()}
}

// runAt runs zoyya for a person, with no terminal, and its clock at now.
func runAt(t *testing.T, d *daemonStub, now time.Time, args ...string) ran {
	t.Helper()
	var o, e bytes.Buffer
	env := Env{Stdout: &o, Stderr: &e, Version: "9.9.9", Daemon: d.Do, Now: func() time.Time { return now },
		Caller: func() caller.Caller { return caller.Caller{Kind: caller.Person} }}
	code := Run(args, env)
	return ran{code, o.String(), e.String()}
}

// clocks are the times the tests of --since and --until run at: a time
// with a fraction of a second, the day two tests with a fixed --until
// stopped passing (2026-12-23), and one far past any fixed time a test
// might name. A test that passes at all three counts from its clock.
var clocks = []time.Time{
	time.Date(2026, 12, 23, 9, 30, 15, 500_000_000, time.UTC),
	time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
	time.Date(2150, 6, 1, 12, 0, 0, 0, time.UTC),
}

// tomorrowAt10 is 10:00 of the day after now, in UTC+7, as a person types
// it, and the same time in UTC, as zoyyad gets it: always after now.
func tomorrowAt10(now time.Time) (typed, sent string) {
	zone := time.FixedZone("UTC+7", 7*3600)
	d := now.In(zone).AddDate(0, 0, 1)
	at := time.Date(d.Year(), d.Month(), d.Day(), 10, 0, 0, 0, zone)
	return at.Format(time.RFC3339), at.UTC().Format(time.RFC3339)
}

func jsonOf(t *testing.T, r ran) envelope {
	t.Helper()
	if r.stderr != "" {
		t.Errorf("stderr in JSON mode: %q", r.stderr)
	}
	return decode(t, r.stdout)
}

var snakeKey = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

func checkSnakeKeys(t *testing.T, raw []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if !snakeKey.MatchString(k) {
					t.Errorf("JSON key %q is not snake_case", k)
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
}

func statusAnswer() api.StatusData {
	return api.StatusData{
		Service: "running", Version: "0.1.0", API: 1,
		Caller: api.CallerData{Account: "admin", UID: 0, Kind: "person"},
		Mode:   "silent-allow", ModeSet: "ask", FailAction: "open", Profile: "office", RuleCount: 3, Generation: 7,
		Files: []config.FileState{
			{Name: "rules.toml", From: "file", Held: []string{"mode silent-allow"}, Import: "sudo zoyya import /etc/zoyya/rules.toml"},
			{Name: "config.toml", From: "default"},
		},
		Log: &api.LogData{State: "open", LastRow: &api.Row{Seq: 12, At: "2026-12-14T10:00:00Z", Outcome: "ok"}},
	}
}

func TestStatusText(t *testing.T) {
	r := runWith(t, okData(statusAnswer()), true, caller.Person, "status")
	want := "" +
		"zoyya    9.9.9, zoyyad 0.1.0 (socket API 1)\n" +
		"service  running\n" +
		"mode     silent-allow (if zoyyad stops, connections that no cached rule denies pass)\n" +
		"           set: ask (Coming soon; until then every connection passes)\n" +
		"profile  office\n" +
		"rules    3 in force, generation 7\n" +
		"files    rules.toml: from file\n" +
		"           held: mode silent-allow\n" +
		"           to apply the held parts, run: sudo zoyya import /etc/zoyya/rules.toml\n" +
		"         config.toml: from default\n" +
		"log      open, last row 12 (ok) at 2026-12-14T10:00:00Z\n" +
		"caller   admin, person\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
}

func TestStatusJSON(t *testing.T) {
	r := runWith(t, okData(statusAnswer()), false, caller.Script, "status")
	e := jsonOf(t, r)
	if r.code != 0 || !e.OK || e.Command != "status" || e.Meta.Contract != 1 || e.Meta.Version != "9.9.9" {
		t.Fatalf("exit %d, envelope %+v", r.code, e)
	}
	var d api.StatusData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if d.Mode != "silent-allow" || d.ModeSet != "ask" || d.FailAction != "open" || d.RuleCount != 3 || d.Generation != 7 ||
		d.Files[0].Import != "sudo zoyya import /etc/zoyya/rules.toml" || d.Log.LastRow.Seq != 12 || d.Version != "0.1.0" {
		t.Fatalf("data %+v", d)
	}
	checkSnakeKeys(t, e.Data)
}

func TestStatusAsksTheDaemonForStatusWithNothingElse(t *testing.T) {
	d := okData(statusAnswer())
	runWith(t, d, false, caller.Person, "status")
	if len(d.reqs) != 1 {
		t.Fatalf("%d requests", len(d.reqs))
	}
	if r := d.reqs[0]; r.Command != "status" || r.API != api.Version || len(r.Args) != 0 || r.DryRun || r.Approve != (api.Approve{}) {
		t.Fatalf("request %+v", r)
	}
}

func doctorAnswer() api.DoctorData {
	return api.DoctorData{Healthy: false, Checks: []api.Check{
		{Name: "state folder", Status: "ok", Message: "/var/lib/zoyya is mode 0700"},
		{Name: "audit chain", Status: "fail", Message: "the audit chain does not check at row 4", Fix: "run `zoyya audit check`"},
		{Name: "sensor", Status: "not_installed", Message: "the platform sensor is not installed yet"},
	}}
}

func TestDoctorText(t *testing.T) {
	r := runWith(t, okData(doctorAnswer()), true, caller.Person, "doctor")
	want := "" +
		"ok             socket folder  the socket and its folder belong to root and others cannot change them\n" +
		"ok             daemon         zoyyad answers\n" +
		"ok             state folder   /var/lib/zoyya is mode 0700\n" +
		"FAIL           audit chain    the audit chain does not check at row 4\n" +
		"                              fix: run `zoyya audit check`\n" +
		"not installed  sensor         the platform sensor is not installed yet\n" +
		"1 check(s) failed.\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
}

func TestDoctorJSON(t *testing.T) {
	r := runWith(t, okData(doctorAnswer()), false, caller.Script, "doctor")
	e := jsonOf(t, r)
	var d api.DoctorData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if r.code != 0 || !e.OK || d.Healthy || len(d.Checks) != 5 || d.Checks[0].Name != "socket folder" || d.Checks[1].Name != "daemon" {
		t.Fatalf("exit %d, data %+v", r.code, d)
	}
	checkSnakeKeys(t, e.Data)
}

func TestDoctorIsHealthyWhenOnlyTheSensorIsNotInstalled(t *testing.T) {
	d := okData(api.DoctorData{Healthy: true, Checks: []api.Check{
		{Name: "sensor", Status: "not_installed", Message: "the platform sensor is not installed yet"}}})
	r := runWith(t, d, true, caller.Person, "doctor")
	if r.code != 0 || !strings.HasSuffix(r.stdout, "Nothing that was checked is wrong.\n") ||
		!strings.Contains(r.stdout, "not installed  sensor") {
		t.Fatalf("exit %d\n%s", r.code, r.stdout)
	}
}

func TestDoctorWithTheDaemonDownStillSaysWhatItChecked(t *testing.T) {
	r := runWith(t, down(errors.New("dial unix /run/zoyya/zoyyad.sock: connect: no such file or directory")), false, caller.Script, "doctor")
	e := jsonOf(t, r)
	if r.code != out.ExitUnreachable || e.OK || e.Error == nil || e.Error.Code != "SERVICE_UNREACHABLE" {
		t.Fatalf("exit %d, envelope %+v", r.code, e)
	}
	var d api.DoctorData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatalf("data: %v", err)
	}
	if d.Healthy || len(d.Checks) != 2 || d.Checks[1].Name != "daemon" || d.Checks[1].Status != "fail" ||
		!strings.Contains(d.Checks[1].Fix, "zoyya service start") {
		t.Fatalf("data %+v", d)
	}
	// At a terminal: the table on stdout, the error and its hint on stderr.
	r = runWith(t, down(errors.New("connection refused")), true, caller.Person, "doctor")
	if r.code != 4 || !strings.Contains(r.stdout, "FAIL           daemon") || !strings.Contains(r.stdout, "fix: install the service with `sudo zoyya service install`, or start it") ||
		!strings.Contains(r.stderr, "SERVICE_UNREACHABLE") || !strings.Contains(r.stderr, "hint:") {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestDoctorSaysWhenTheSocketIsNotTrusted(t *testing.T) {
	cause := &DialError{Err: errors.New("the socket folder /run/zoyya is writable by other accounts (mode 0777): not trusted"), Untrusted: true}
	r := runWith(t, down(cause), false, caller.Script, "doctor")
	e := jsonOf(t, r)
	var d api.DoctorData
	_ = json.Unmarshal(e.Data, &d)
	if r.code != 4 || len(d.Checks) != 2 || d.Checks[0].Name != "socket folder" || d.Checks[0].Status != "fail" ||
		!strings.Contains(d.Checks[0].Message, "writable by other accounts") || d.Checks[1].Status != "fail" {
		t.Fatalf("exit %d, data %+v", r.code, d)
	}
}

// On a system without zoyyad (Windows today) doctor says the daemon and the
// sensor are Coming soon, with no fix to run, and keeps the error's code.
func TestDoctorSaysComingSoonWhereThePlatformIsUnsupported(t *testing.T) {
	cause := out.Errf(out.PlatformUnsupported, "hint", "zoyyad runs on Linux and macOS for now")
	r := runWith(t, down(cause), false, caller.Script, "doctor")
	e := jsonOf(t, r)
	var d api.DoctorData
	_ = json.Unmarshal(e.Data, &d)
	if r.code != 2 || e.Error.Code != "PLATFORM_UNSUPPORTED" || len(d.Checks) != 2 || d.Healthy {
		t.Fatalf("exit %d, envelope %+v, data %+v", r.code, e, d)
	}
	for _, c := range d.Checks {
		if c.Status != api.CheckNotInstalled || !strings.Contains(c.Message, "Coming soon") || c.Fix != "" {
			t.Fatalf("check %+v", c)
		}
	}
	if d.Checks[1].Name != "sensor" {
		t.Fatalf("checks %+v", d.Checks)
	}
}

func showAnswer() config.ShowData {
	return config.ShowData{Generation: 2, Settings: []config.SettingData{
		{Key: "mode", Value: "ask", Set: true},
		{Key: "profile", Value: "default"},
		{Key: "retention", Value: "90d", Set: true, Locked: true},
		{Key: "dns.except", Value: []string{}},
		{Key: "dns.fallback", Value: "off"},
	}, Files: []config.FileState{{Name: "config.toml", From: "file", Problems: []string{"line 3: bad\x1b[31m value"}}}}
}

func TestConfigShowText(t *testing.T) {
	r := runWith(t, okData(showAnswer()), true, caller.Person, "config", "show")
	want := "" +
		"mode          ask      set\n" +
		"profile       default  default\n" +
		"retention     90d      set by the managed policy\n" +
		"dns.except    (none)   default\n" +
		"dns.fallback  off      default\n" +
		"problem in config.toml: line 3: bad?[31m value\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
	if strings.ContainsRune(r.stdout, 0x1b) {
		t.Fatal("a control character from the daemon reached the terminal")
	}
}

func TestConfigShowJSON(t *testing.T) {
	r := runWith(t, okData(showAnswer()), false, caller.Script, "config", "show")
	e := jsonOf(t, r)
	var d config.ShowData
	if err := json.Unmarshal(e.Data, &d); err != nil || len(d.Settings) != 5 || d.Generation != 2 || d.Settings[2].Locked != true {
		t.Fatalf("data %s (%v)", e.Data, err)
	}
	if r.code != 0 || e.Command != "config show" {
		t.Fatalf("exit %d command %q", r.code, e.Command)
	}
	checkSnakeKeys(t, e.Data)
}

func TestConfigGetText(t *testing.T) {
	d := okData(api.ConfigGetData{Key: "retention", Value: "90d", Set: true})
	r := runWith(t, d, true, caller.Person, "config", "get", "retention")
	if r.code != 0 || r.stdout != "90d\n" || r.stderr != "" {
		t.Fatalf("%+v", r)
	}
	if req := d.reqs[0]; req.Command != "config get" || string(req.Args) != `{"key":"retention"}` {
		t.Fatalf("request %+v", req)
	}
	r = runWith(t, okData(api.ConfigGetData{Key: "dns.except", Value: []string{"a.example", "lan"}}), true, caller.Person, "config", "get", "dns.except")
	if r.stdout != "a.example,lan\n" {
		t.Fatalf("list: %q", r.stdout)
	}
}

func TestConfigGetJSON(t *testing.T) {
	r := runWith(t, okData(api.ConfigGetData{Key: "mode", Value: "ask", Set: true}), false, caller.Script, "config", "get", "mode")
	e := jsonOf(t, r)
	var d api.ConfigGetData
	if err := json.Unmarshal(e.Data, &d); err != nil || d.Key != "mode" || d.Value != "ask" || !d.Set || e.Command != "config get" {
		t.Fatalf("data %s (%v)", e.Data, err)
	}
	checkSnakeKeys(t, e.Data)
}

func TestConfigSetText(t *testing.T) {
	d := okData(api.ConfigSetData{Key: "mode", OldValue: "silent-allow", Value: "ask", Changed: true})
	r := runWith(t, d, true, caller.Person, "config", "set", "mode", "ask")
	if r.code != 0 || r.stdout != "mode: silent-allow -> ask\n" || r.stderr != "" {
		t.Fatalf("%+v", r)
	}
	if req := d.reqs[0]; req.Command != "config set" || string(req.Args) != `{"key":"mode","value":"ask"}` || req.DryRun {
		t.Fatalf("request %+v", req)
	}
	r = runWith(t, okData(api.ConfigSetData{Key: "mode", OldValue: "ask", Value: "ask"}), true, caller.Person, "config", "set", "mode", "ask")
	if r.stdout != "mode is ask already: nothing was changed\n" {
		t.Fatalf("unchanged: %q", r.stdout)
	}
}

func TestConfigSetJSON(t *testing.T) {
	d := okData(api.ConfigSetData{Key: "allow-dns", OldValue: "on", Value: "off", Changed: true})
	r := runWith(t, d, false, caller.Script, "config", "set", "allow-dns", "off")
	e := jsonOf(t, r)
	var got api.ConfigSetData
	if err := json.Unmarshal(e.Data, &got); err != nil || got.Key != "allow-dns" || got.OldValue != "on" || got.Value != "off" || !got.Changed {
		t.Fatalf("data %s (%v)", e.Data, err)
	}
	if e.Command != "config set" || r.code != 0 {
		t.Fatalf("exit %d command %q", r.code, e.Command)
	}
	checkSnakeKeys(t, e.Data)
}

func TestConfigSetDryRunSaysWhatItWouldNeed(t *testing.T) {
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command,
			Data: api.ConfigSetData{Key: "allow-platform", OldValue: "off", Value: "on", Changed: true, DryRun: true},
			Meta: out.Meta{WouldNeed: []string{"admin rights", "a person's yes at the person check"}}}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "config", "set", "allow-platform", "on", "--dry-run")
	want := "would set allow-platform from off to on\nwould need: admin rights, a person's yes at the person check\n"
	if r.code != 0 || r.stdout != want || !d.reqs[0].DryRun {
		t.Fatalf("exit %d %q dry %v", r.code, r.stdout, d.reqs[0].DryRun)
	}
	var env struct {
		Meta struct {
			WouldNeed []string `json:"would_need"`
		} `json:"meta"`
	}
	r2 := runWith(t, &daemonStub{answer: d.answer}, false, caller.Script, "config", "set", "allow-platform", "on", "--dry-run")
	if err := json.Unmarshal([]byte(r2.stdout), &env); err != nil || len(env.Meta.WouldNeed) != 2 {
		t.Fatalf("meta %s (%v)", r2.stdout, err)
	}
}

func TestConfigSetWithoutAValuePrintsTheChoices(t *testing.T) {
	d := down(errors.New("must not be called"))
	r := runWith(t, d, true, caller.Person, "config", "set", "mode")
	want := "" +
		"mode: What Zoyya does with a connection that no rule decides\n" +
		"  silent-allow  let it pass and log it\n" +
		"  silent-deny   block it and log it; while zoyyad is gone only DNS and localhost pass (allow-dns, allow-localhost)\n" +
		"  ask           hold it and ask you (Coming soon; until then every connection passes)\n" +
		"  block-all     block everything but DNS and localhost (allow-dns, allow-localhost); goes back to the mode before after 60 seconds unless you set block-all again to confirm\n" +
		"after install: silent-allow\n"
	if r.code != 0 || r.stdout != want || len(d.reqs) != 0 {
		t.Fatalf("exit %d, %d requests\n%s", r.code, len(d.reqs), r.stdout)
	}
	e := jsonOf(t, runWith(t, d, false, caller.Script, "config", "set", "allow-dns"))
	var h config.KeyHelp
	if err := json.Unmarshal(e.Data, &h); err != nil || h.Key != "allow-dns" || len(h.Choices) != 2 || !h.Enumerated {
		t.Fatalf("data %s (%v)", e.Data, err)
	}
	checkSnakeKeys(t, e.Data)
	e = jsonOf(t, runWith(t, d, false, caller.Script, "config", "set", "nope"))
	if e.Error == nil || e.Error.Code != "USAGE" || len(d.reqs) != 0 {
		t.Fatalf("unknown key: %+v", e)
	}
}

// Every command that needs the daemon says so, with the same code and exit,
// when the daemon does not answer.
func TestDaemonDownIsServiceUnreachableForEveryCommand(t *testing.T) {
	for _, args := range [][]string{
		{"status"}, {"config", "show"}, {"config", "get", "mode"}, {"config", "set", "mode", "ask"},
	} {
		cmd := strings.Join(args[:min(len(args), 2)], " ")
		cause := errors.New("dial unix /run/zoyya/zoyyad.sock: connect: no such file or directory")
		e := jsonOf(t, runWith(t, down(cause), false, caller.Script, args...))
		if e.OK || e.Error == nil || e.Error.Code != "SERVICE_UNREACHABLE" || e.Command != cmd {
			t.Errorf("%s: envelope %+v", cmd, e)
			continue
		}
		if !strings.Contains(e.Error.Hint, "zoyya service start") || !strings.Contains(e.Error.Message, "no such file or directory") {
			t.Errorf("%s: message %q hint %q", cmd, e.Error.Message, e.Error.Hint)
		}
		r := runWith(t, down(cause), true, caller.Person, args...)
		if r.code != out.ExitUnreachable || r.stdout != "" || !strings.Contains(r.stderr, "SERVICE_UNREACHABLE") || !strings.Contains(r.stderr, "hint:") {
			t.Errorf("%s: text %+v", cmd, r)
		}
		if r := runWith(t, down(cause), false, caller.Script, args...); r.code != 4 {
			t.Errorf("%s: exit %d; want 4", cmd, r.code)
		}
	}
}

func TestNoDaemonWiredIsServiceUnreachable(t *testing.T) {
	e := jsonOf(t, runWith(t, nil, false, caller.Script, "status"))
	if e.Error == nil || e.Error.Code != "SERVICE_UNREACHABLE" {
		t.Fatalf("%+v", e)
	}
}

func TestADaemonThatTakesTooLongIsServiceTimeout(t *testing.T) {
	r := runWith(t, down(context.DeadlineExceeded), false, caller.Script, "status")
	if e := decode(t, r.stdout); r.code != out.ExitTimeout || e.Error == nil || e.Error.Code != "SERVICE_TIMEOUT" {
		t.Fatalf("exit %d, %+v", r.code, e)
	}
}

func TestARefusalOfTheDaemonKeepsItsCodeExitAndHint(t *testing.T) {
	hint := "stop and ask the person to run `sudo zoyya config set mode silent-allow` themselves; no flag lifts this stop"
	d := refuses(out.NeedsPerson, "config set is for a person only, and an AI agent makes this request", hint)
	r := runWith(t, d, false, caller.Agent, "config", "set", "mode", "silent-allow")
	e := jsonOf(t, r)
	if r.code != out.ExitApproval || e.OK || e.Error.Code != "NEEDS_PERSON" || e.Error.Hint != hint || e.Command != "config set" {
		t.Fatalf("exit %d, %+v", r.code, e.Error)
	}
	r = runWith(t, d, true, caller.Agent, "config", "set", "mode", "silent-allow")
	if r.code != 6 || r.stdout != "" || !strings.Contains(r.stderr, "hint: "+hint) {
		t.Fatalf("text: %+v", r)
	}
}

func TestTheRequestCarriesWhoCallsAndWhatWasTyped(t *testing.T) {
	cases := []struct {
		who   caller.Kind
		agent bool
	}{{caller.Agent, true}, {caller.Person, false}, {caller.Script, false}}
	for _, c := range cases {
		d := okData(api.ConfigSetData{Key: "allow-dns", OldValue: "on", Value: "off", Changed: true})
		runWith(t, d, false, c.who, "config", "set", "allow-dns", "off", "--yes")
		req := d.reqs[0]
		if req.Caller.Agent != c.agent {
			t.Errorf("caller %v: agent claim %v; want %v", c.who, req.Caller.Agent, c.agent)
		}
		if !req.Approve.Yes || req.Approve.AllowDangerous {
			t.Errorf("approve %+v; want yes only", req.Approve)
		}
		// Only a person is shown the prompt of the person check.
		if req.Caller.Prompt != (c.who == caller.Person) {
			t.Errorf("caller %v: prompt %v", c.who, req.Caller.Prompt)
		}
	}
	// Nobody was detected: no claim is made, the daemon decides.
	d := okData(api.ConfigSetData{Key: "allow-dns", Changed: true})
	var o, e bytes.Buffer
	Run([]string{"config", "set", "allow-dns", "off"}, Env{Stdout: &o, Stderr: &e, Daemon: d.Do})
	if d.reqs[0].Caller.Agent || d.reqs[0].Caller.Prompt {
		t.Error("an agent claim or a prompt with nobody detected")
	}
}

func TestACommandTakesTheNamesItHas(t *testing.T) {
	d := okData(nil)
	for _, args := range [][]string{
		{"status", "extra"}, {"doctor", "extra"}, {"config", "show", "mode"},
		{"config", "get"}, {"config", "get", "a", "b"}, {"config", "set"}, {"config", "set", "mode", "ask", "extra"},
	} {
		r := runWith(t, d, false, caller.Script, args...)
		e := decode(t, r.stdout)
		if r.code != 2 || e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%v: exit %d, %+v", args, r.code, e)
		}
	}
	if len(d.reqs) != 0 {
		t.Fatalf("%d requests for commands that were refused", len(d.reqs))
	}
}

// A list key takes an empty value: it is a name word like any other.
func TestConfigSetTakesAnEmptyValue(t *testing.T) {
	d := okData(api.ConfigSetData{Key: "dns.except", OldValue: []string{"lan"}, Value: []string{}, Changed: true})
	r := runWith(t, d, true, caller.Person, "config", "set", "dns.except", "")
	if r.code != 0 || string(d.reqs[0].Args) != `{"key":"dns.except","value":""}` || r.stdout != "dns.except: lan -> (none)\n" {
		t.Fatalf("exit %d args %s out %q", r.code, d.reqs[0].Args, r.stdout)
	}
}

// What the daemon sends is printed at a terminal only after control
// characters are taken out, in a warning too.
func TestWarningsOfTheDaemonAreShownAndCleaned(t *testing.T) {
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command,
			Data: api.ConfigSetData{Key: "allow-dns", OldValue: "on", Value: "off", Changed: true},
			Meta: out.Meta{Warnings: []string{"the outcome row\x1b[2J was not written"}}}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "config", "set", "allow-dns", "off")
	if r.code != 0 || r.stderr != "warning: the outcome row?[2J was not written\n" {
		t.Fatalf("%+v", r)
	}
}
