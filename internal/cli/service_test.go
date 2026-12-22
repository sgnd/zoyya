package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/service"
)

// systemd stands in for systemctl and journalctl.
type systemd struct {
	active bool
	ran    []string
	lines  []string
}

func (s *systemd) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	s.ran = append(s.ran, cmd)
	switch cmd {
	case "systemctl is-active " + service.UnitName:
		if s.active {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit status 3")
	case "systemctl start " + service.UnitName:
		s.active = true
	case "systemctl disable --now " + service.UnitName:
		s.active = false
	}
	return nil, nil
}

func (s *systemd) Lines(_ context.Context, each func([]byte) error, name string, args ...string) error {
	s.ran = append(s.ran, strings.Join(append([]string{name}, args...), " "))
	for _, l := range s.lines {
		if err := each([]byte(l)); err != nil {
			return err
		}
	}
	return nil
}

// machine is a computer with the zoyya package installed and zoyya's data.
func machine(t *testing.T, active bool) (*service.Manager, *systemd) {
	t.Helper()
	root := t.TempDir()
	for _, p := range []string{service.PackagedUnit, "/etc/zoyya/rules.toml", "/var/lib/zoyya/zoyya.db"} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sys := &systemd{active: active}
	return &service.Manager{Root: root, Sys: sys}, sys
}

// runService runs args as root or not, against the stub of zoyyad d (nil:
// zoyyad does not answer) and the machine m (nil: not Linux).
func runService(t *testing.T, m *service.Manager, d *daemonStub, admin bool, args ...string) ran {
	t.Helper()
	var o, e bytes.Buffer
	env := Env{Stdout: &o, Stderr: &e, Version: "9.9.9",
		Caller:  func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		Service: m, Admin: func() bool { return admin }}
	if d == nil {
		d = down(errors.New("connect: no such file or directory"))
	}
	env.Daemon = d.Do
	code := Run(args, env)
	return ran{code, o.String(), e.String()}
}

func errCode(t *testing.T, r ran) string {
	t.Helper()
	e := decode(t, r.stdout)
	if e.Error == nil {
		return ""
	}
	return e.Error.Code
}

func TestServiceCommandsOutsideLinuxArePlatformUnsupported(t *testing.T) {
	for _, cmd := range []string{"install", "uninstall", "start", "stop", "read"} {
		r := runService(t, nil, nil, true, "service", cmd)
		if errCode(t, r) != "PLATFORM_UNSUPPORTED" || r.code != out.ExitUsage {
			t.Errorf("service %s: exit %d, %s", cmd, r.code, r.stdout)
		}
	}
}

func TestServiceInstallAndStartNeedAdminRights(t *testing.T) {
	for _, cmd := range []string{"install", "start"} {
		m, sys := machine(t, false)
		r := runService(t, m, nil, false, "service", cmd)
		if errCode(t, r) != "ADMIN_REQUIRED" || r.code != out.ExitApproval {
			t.Errorf("service %s: exit %d, %s", cmd, r.code, r.stdout)
		}
		if len(sys.ran) != 0 {
			t.Errorf("service %s without admin ran %q", cmd, sys.ran)
		}
		// A dry run only reads, and needs none.
		r = runService(t, m, nil, false, "service", cmd, "--dry-run")
		if r.code != 0 || sys.active {
			t.Errorf("service %s --dry-run: exit %d, %s", cmd, r.code, r.stdout)
		}
	}
}

func TestServiceInstallFromThePackageStartsZoyyad(t *testing.T) {
	m, sys := machine(t, false)
	r := runService(t, m, nil, true, "service", "install", "-o", "text")
	if r.code != 0 || !sys.active || !strings.Contains(r.stdout, "from the package, enabled at boot and running") {
		t.Fatalf("exit %d, %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestServiceStartOfARunningZoyyad(t *testing.T) {
	m, _ := machine(t, true)
	r := runService(t, m, nil, true, "service", "start", "-o", "text")
	if r.code != 0 || r.stdout != "zoyyad runs already\n" {
		t.Fatalf("exit %d, %q", r.code, r.stdout)
	}
}

// service stop is zoyyad's to judge: its refusal is the answer, and nothing
// on the machine changes.
func TestServiceStopRelaysTheRefusalOfZoyyad(t *testing.T) {
	m, sys := machine(t, true)
	d := refuses(out.NeedsPerson, "service stop is for a person only", "stop and ask the person to run `sudo zoyya service stop`")
	r := runService(t, m, d, true, "service", "stop")
	if errCode(t, r) != "NEEDS_PERSON" || r.code != out.ExitApproval || !sys.active {
		t.Fatalf("exit %d, %s", r.code, r.stdout)
	}
	if len(d.reqs) != 1 || d.reqs[0].Command != "service stop" {
		t.Fatalf("requests %+v", d.reqs)
	}
}

func TestServiceStopConfirmedWaitsTillZoyyadEnds(t *testing.T) {
	m, sys := machine(t, false) // zoyyad ended right after its answer
	d := okData(api.ServiceData{Action: "stop"})
	r := runService(t, m, d, true, "service", "stop", "-o", "text")
	if r.code != 0 || !strings.Contains(r.stdout, "zoyyad stopped") {
		t.Fatalf("exit %d, %q %q", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(strings.Join(sys.ran, ";"), "systemctl stop") {
		t.Fatal("the command line stopped zoyyad itself")
	}
}

func TestServiceStopOfAStoppedZoyyadHasNothingToDo(t *testing.T) {
	m, _ := machine(t, false)
	r := runService(t, m, nil, false, "service", "stop", "-o", "text")
	if r.code != 0 || !strings.Contains(r.stdout, "nothing to stop") {
		t.Fatalf("exit %d, %q", r.code, r.stdout)
	}
	// Running and not answering is an error, not a stop.
	m, _ = machine(t, true)
	r = runService(t, m, nil, true, "service", "stop")
	if errCode(t, r) != "SERVICE_UNREACHABLE" {
		t.Fatalf("exit %d, %s", r.code, r.stdout)
	}
}

func TestServiceUninstallRemovesOnlyWhatZoyyadConfirmed(t *testing.T) {
	m, sys := machine(t, true)
	r := runService(t, m, refuses(out.NeedsPerson, "for a person only", "ask the person"), true, "service", "uninstall")
	if errCode(t, r) != "NEEDS_PERSON" || !sys.active {
		t.Fatalf("refused: exit %d, %s", r.code, r.stdout)
	}
	for _, p := range []string{"/etc/zoyya", "/var/lib/zoyya"} {
		if _, err := os.Stat(filepath.Join(m.Root, p)); err != nil {
			t.Fatalf("a refused uninstall removed %s", p)
		}
	}
	// zoyyad confirmed another uninstall than the one asked for: nothing.
	r = runService(t, m, okData(api.ServiceData{Action: "uninstall", KeepData: false}), true, "service", "uninstall", "--keep-data")
	if errCode(t, r) != "SERVICE_DENIED" || !sys.active {
		t.Fatalf("mismatch: exit %d, %s", r.code, r.stdout)
	}
	d := okData(api.ServiceData{Action: "uninstall", KeepData: false})
	r = runService(t, m, d, true, "service", "uninstall", "-o", "text")
	if r.code != 0 || sys.active {
		t.Fatalf("confirmed: exit %d, %q %q", r.code, r.stdout, r.stderr)
	}
	for _, p := range []string{"/etc/zoyya", "/var/lib/zoyya"} {
		if _, err := os.Stat(filepath.Join(m.Root, p)); err == nil {
			t.Fatalf("%s is still there", p)
		}
	}
	if !strings.Contains(r.stdout, "remove the program too") {
		t.Fatalf("no package command: %q", r.stdout)
	}
	if string(d.reqs[0].Args) != `{"keep_data":false}` {
		t.Fatalf("args %s", d.reqs[0].Args)
	}
}

func TestServiceUninstallOfNothingIsServiceMissing(t *testing.T) {
	m := &service.Manager{Root: t.TempDir(), Sys: &systemd{}}
	r := runService(t, m, nil, true, "service", "uninstall")
	if errCode(t, r) != "SERVICE_MISSING" || r.code != out.ExitNotFound {
		t.Fatalf("exit %d, %s", r.code, r.stdout)
	}
}

func TestServiceReadPrintsTheLogSafely(t *testing.T) {
	m, sys := machine(t, true)
	sys.lines = []string{
		`{"__REALTIME_TIMESTAMP":"1766484000000000","MESSAGE":"zoyyad: started"}`,
		`{"__REALTIME_TIMESTAMP":"1766484001000000","MESSAGE":"evil\u001b[2Jline\nbreak"}`,
	}
	r := runService(t, m, nil, true, "service", "read", "-o", "text", "--since", "1h")
	want := "2025-12-23T10:00:00.000000Z  zoyyad: started\n2025-12-23T10:00:01.000000Z  evil?[2Jline?break\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d, %q", r.code, r.stdout)
	}
	if !strings.Contains(sys.ran[0], "--since @") {
		t.Fatalf("ran %q", sys.ran)
	}
	var d struct {
		Lines []service.Line `json:"lines"`
	}
	r = runService(t, m, nil, true, "service", "read")
	if err := decodeInto(r.stdout, &d); err != nil || len(d.Lines) != 2 {
		t.Fatalf("%v, %s", err, r.stdout)
	}
}

func TestServiceReadAsAUserWhoSeesNothingSaysWhy(t *testing.T) {
	m, _ := machine(t, true)
	r := runService(t, m, nil, false, "service", "read", "-o", "text")
	if r.code != 0 || !strings.Contains(r.stderr, "run it with sudo") {
		t.Fatalf("exit %d, %q", r.code, r.stderr)
	}
}

func TestServiceReadRefusesWhatItCannotDo(t *testing.T) {
	m, _ := machine(t, true)
	for args, code := range map[string]string{
		"--debug dns":           "NOT_BUILT",
		"--since soon":          "USAGE",
		"--since 1h --until 2h": "USAGE",
		"--until 99999999d":     "USAGE",
		"--since 2026-13-01":    "USAGE",
	} {
		r := runService(t, m, nil, true, append([]string{"service", "read"}, strings.Fields(args)...)...)
		if got := errCode(t, r); got != code {
			t.Errorf("%s: %s, want %s", args, got, code)
		}
	}
}

func TestParseWhen(t *testing.T) {
	loc := time.FixedZone("WIB", 7*3600)
	now := time.Date(2026, 12, 23, 10, 30, 0, 0, loc)
	for in, want := range map[string]time.Time{
		"30m":                  now.Add(-30 * time.Minute),
		"7d":                   now.Add(-7 * 24 * time.Hour),
		"today":                time.Date(2026, 12, 23, 0, 0, 0, 0, loc),
		"yesterday":            time.Date(2026, 12, 22, 0, 0, 0, 0, loc),
		"2026-12-01":           time.Date(2026, 12, 1, 0, 0, 0, 0, loc),
		"2026-12-01T09:00:00Z": time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
	} {
		got, oe := parseWhen("since", in, now)
		if oe != nil || !got.Equal(want) {
			t.Errorf("%s: %v, %v; want %v", in, got, oe, want)
		}
	}
	for _, bad := range []string{"", "-1h", "1w", "1234567d", "36501d", "now", "1h30m"} {
		if _, oe := parseWhen("since", bad, now); oe == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// decodeInto reads the data of the envelope in s into v.
func decodeInto(s string, v any) error {
	var e struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		return err
	}
	return json.Unmarshal(e.Data, v)
}

// At the bound of service read, the answer says only the newest lines are
// shown.
func TestServiceReadSaysWhenItHitTheBound(t *testing.T) {
	m, sys := machine(t, true)
	sys.lines = make([]string, service.MaxLines)
	for i := range sys.lines {
		sys.lines[i] = `{"__REALTIME_TIMESTAMP":"1766484000000000","MESSAGE":"line"}`
	}
	r := runService(t, m, nil, true, "service", "read", "-o", "text")
	if r.code != 0 || !strings.Contains(r.stderr, "only the newest 10000 lines are shown") {
		t.Fatalf("exit %d, %q", r.code, r.stderr)
	}
	sys.lines = sys.lines[:service.MaxLines-1]
	r = runService(t, m, nil, true, "service", "read", "-o", "text")
	if strings.Contains(r.stderr, "newest") {
		t.Fatalf("a warning under the bound: %q", r.stderr)
	}
}
