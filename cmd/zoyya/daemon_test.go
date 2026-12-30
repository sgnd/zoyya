//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/store"
)

type fixture struct {
	sock  socket
	files string
	cfg   *config.Store
	log   *store.Store
}

// serve starts a real zoyyad (config store, log and socket in temporary
// folders) that takes every peer for root, as the daemon would see it when
// the command runs under sudo. It stops with the test.
func serve(t *testing.T) fixture {
	t.Helper()
	return serveWith(t, "", func(int32) (string, bool) { return "", true }, nil)
}

// serveWith is serve with rules.toml written first (when rulesText is not
// empty), ancestors as zoyyad's look at the processes above a caller, and
// person as its person check (nil: none).
func serveWith(t *testing.T, rulesText string, ancestors func(int32) (string, bool), person presence.Checker) fixture {
	t.Helper()
	me := uint32(os.Geteuid())
	base := t.TempDir()
	paths := config.Paths{Dir: filepath.Join(base, "etc"), State: filepath.Join(base, "state")}
	if rulesText != "" {
		if err := os.MkdirAll(paths.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(paths.Dir, config.RulesFile), []byte(rulesText), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.New(context.Background(), config.Options{Paths: paths, Owner: me,
		Record: func(context.Context, config.Change) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	log, err := store.Open(context.Background(), store.Options{Dir: paths.State, Owner: me})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	dir, err := os.MkdirTemp("", "zy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	ln, err := transport.Listen(path, transport.ListenConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := daemon.New(daemon.Config{
		Version: "0.1.0", Ancestors: ancestors, Person: person, Store: cfg, Audit: log, Paths: paths, Owner: me,
		PeerOf: func(c net.Conn) (transport.Peer, error) {
			p, err := transport.PeerOf(c)
			p.UID = 0
			return p, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("zoyyad did not stop")
		}
	})
	return fixture{sock: socket{path: path, serverUID: me}, files: paths.Dir, cfg: cfg, log: log}
}

func runCmd(t *testing.T, sock socket, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = runWith(args, &o, &e, sock)
	return code, o.String(), e.String()
}

func envelopeOf(t *testing.T, s string) (ok bool, command string, data map[string]any, errCode string) {
	t.Helper()
	var e struct {
		OK      bool           `json:"ok"`
		Command string         `json:"command"`
		Data    map[string]any `json:"data"`
		Error   *struct {
			Code string `json:"code"`
			Hint string `json:"hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		t.Fatalf("not an envelope: %q: %v", s, err)
	}
	if e.Error != nil {
		errCode = e.Error.Code
	}
	return e.OK, e.Command, e.Data, errCode
}

func TestStatusThroughARealDaemon(t *testing.T) {
	f := serve(t)
	code, stdout, stderr := runCmd(t, f.sock, "status", "-o", "json")
	ok, command, data, _ := envelopeOf(t, stdout)
	if code != 0 || !ok || command != "status" || stderr != "" {
		t.Fatalf("exit %d: %s %s", code, stdout, stderr)
	}
	if data["mode"] != "silent-allow" || data["fail_action"] != "open" || data["version"] != "0.1.0" || data["service"] != "running" {
		t.Fatalf("data %v", data)
	}
	code, stdout, _ = runCmd(t, f.sock, "status", "-o", "text")
	if code != 0 || !strings.Contains(stdout, "mode     silent-allow (if zoyyad stops, connections that no cached rule denies pass)") ||
		!strings.Contains(stdout, "zoyyad 0.1.0") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

// A new install, with no config file written yet, runs silent-allow: it
// blocks nothing and records everything, and the person picks another mode
// later.
func TestANewInstallRunsSilentAllow(t *testing.T) {
	f := serve(t)
	if entries, err := os.ReadDir(f.files); err == nil && len(entries) > 0 {
		t.Fatalf("the config folder of a new install holds %d files", len(entries))
	}
	code, stdout, stderr := runCmd(t, f.sock, "config", "get", "mode", "-o", "text")
	if code != 0 || stdout != "silent-allow\n" {
		t.Fatalf("config get mode: exit %d %q %q", code, stdout, stderr)
	}
}

func TestConfigThroughARealDaemon(t *testing.T) {
	f := serve(t)
	// A key nothing reads yet says so, and is refused.
	_, stdout, _ := runCmd(t, f.sock, "config", "get", "make-rules", "-o", "text")
	if stdout != "off (stored, not in force: Coming soon)\n" {
		t.Fatalf("get: %q", stdout)
	}
	code, stdout, _ := runCmd(t, f.sock, "config", "set", "make-rules", "on", "-o", "json")
	if _, _, _, errCode := envelopeOf(t, stdout); code == 0 || errCode != "NOT_BUILT" {
		t.Fatalf("make-rules: exit %d %s", code, stdout)
	}
	if _, err := os.Stat(filepath.Join(f.files, config.SettingsFile)); err == nil {
		t.Fatal("a refused key wrote config.toml")
	}
	// A change that tightens is made, whoever asks, and is in force.
	code, stdout, stderr := runCmd(t, f.sock, "config", "set", "agent-read", "off", "-o", "text")
	if code != 0 || stdout != "agent-read: on -> off\n" {
		t.Fatalf("set: exit %d %q %q", code, stdout, stderr)
	}
	if got, _ := os.ReadFile(filepath.Join(f.files, config.SettingsFile)); string(got) != "agent-read = \"off\"\n" {
		t.Fatalf("config.toml = %q", got)
	}
	if _, stdout, _ = runCmd(t, f.sock, "config", "get", "agent-read", "-o", "text"); stdout != "off\n" {
		t.Fatalf("get after set: %q", stdout)
	}
	// One that loosens waits for a person, whoever asks: there is no person
	// check yet, and the file does not change.
	code, stdout, _ = runCmd(t, f.sock, "config", "set", "agent-read", "on", "-o", "json")
	_, _, _, errCode := envelopeOf(t, stdout)
	if code != 6 || errCode != "NEEDS_PERSON" {
		t.Fatalf("loosening: exit %d %s", code, stdout)
	}
	if got, _ := os.ReadFile(filepath.Join(f.files, config.SettingsFile)); string(got) != "agent-read = \"off\"\n" {
		t.Fatalf("config.toml after a refused change = %q", got)
	}
	code, stdout, _ = runCmd(t, f.sock, "config", "show", "-o", "json")
	_, _, data, _ := envelopeOf(t, stdout)
	if settings, _ := data["settings"].([]any); code != 0 || len(settings) != 16 {
		t.Fatalf("show: exit %d, %d settings", code, len(settings))
	}
	// A dry run changes nothing and says what the real run would need.
	code, stdout, _ = runCmd(t, f.sock, "config", "set", "retention", "60d", "--dry-run", "-o", "text")
	if code != 0 || !strings.HasPrefix(stdout, "would set retention from 30d to 60d\nwould need: ") {
		t.Fatalf("dry run: exit %d %q", code, stdout)
	}
	if got, _ := os.ReadFile(filepath.Join(f.files, config.SettingsFile)); string(got) != "agent-read = \"off\"\n" {
		t.Fatalf("config.toml after a dry run = %q", got)
	}
}

func TestDoctorThroughARealDaemon(t *testing.T) {
	f := serve(t)
	code, stdout, _ := runCmd(t, f.sock, "doctor", "-o", "json")
	ok, _, data, _ := envelopeOf(t, stdout)
	if code != 0 || !ok || data["healthy"] != true {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	code, stdout, _ = runCmd(t, f.sock, "doctor", "-o", "text")
	if code != 0 || !strings.Contains(stdout, "not installed  sensor") || !strings.Contains(stdout, "Nothing that was checked is wrong.") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

func TestADaemonThatIsNotThereIsServiceUnreachable(t *testing.T) {
	sock := socket{path: filepath.Join(t.TempDir(), "none", "zoyyad.sock")}
	for _, args := range [][]string{{"status"}, {"config", "show"}, {"config", "get", "mode"}, {"config", "set", "allow-dns", "off"}, {"doctor"}} {
		code, stdout, _ := runCmd(t, sock, append(args, "-o", "json")...)
		_, _, _, errCode := envelopeOf(t, stdout)
		if code != 4 || errCode != "SERVICE_UNREACHABLE" {
			t.Errorf("%v: exit %d %s", args, code, stdout)
		}
	}
}

// A socket that belongs to another account than the daemon's is not talked
// to: nothing is sent.
func TestASocketOfAnotherAccountIsNotTrusted(t *testing.T) {
	f := serve(t)
	other := f.sock
	other.serverUID = f.sock.serverUID + 1000
	code, stdout, _ := runCmd(t, other, "doctor", "-o", "json")
	_, _, data, errCode := envelopeOf(t, stdout)
	checks, _ := data["checks"].([]any)
	if code != 4 || errCode != "SERVICE_UNREACHABLE" || len(checks) != 2 {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	first, _ := checks[0].(map[string]any)
	if first["name"] != "socket folder" || first["status"] != "fail" {
		t.Fatalf("checks %v", checks)
	}
}
