//go:build linux || darwin

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/store"
)

// logRow writes one connection into the log of f and waits until it is on
// disk.
func logRow(t *testing.T, f fixture, path, host string, port uint16) {
	t.Helper()
	n := f.log.Stats().Written
	f.log.Observe(store.Connection{SeenAt: time.Now(), Account: "1000", Program: store.Program{Path: path},
		Parents: []string{"/usr/bin/bash"}, Direction: "out", Host: host, HostSource: "dns", IP: "192.0.2.1",
		Port: port, Protocol: "tcp", Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"})
	deadline := time.Now().Add(10 * time.Second)
	for f.log.Stats().Written <= n {
		if time.Now().After(deadline) {
			t.Fatal("the row did not reach the log")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConnectionCommandsThroughARealDaemon(t *testing.T) {
	f := serve(t)
	code, stdout, stderr := runCmd(t, f.sock, "connection", "list", "-o", "text")
	if code != 0 || !strings.HasPrefix(stdout, "No connections yet") || stderr != "" {
		t.Fatalf("an empty log: exit %d %q %q", code, stdout, stderr)
	}
	logRow(t, f, "/usr/bin/curl", "example.com", 443)
	logRow(t, f, "/usr/bin/wget", "", 80)
	code, stdout, _ = runCmd(t, f.sock, "connection", "list", "-o", "json")
	ok, command, data, _ := envelopeOf(t, stdout)
	rows, _ := data["connections"].([]any)
	if code != 0 || !ok || command != "connection list" || len(rows) != 2 || data["accounts"] != "all" {
		t.Fatalf("exit %d %s", code, stdout)
	}
	code, stdout, _ = runCmd(t, f.sock, "connection", "list", "--group", "domain", "-o", "text")
	if code != 0 || !strings.Contains(stdout, "example.com") || !strings.Contains(stdout, "192.0.2.1") {
		t.Fatalf("grouped: exit %d\n%s", code, stdout)
	}
	code, stdout, _ = runCmd(t, f.sock, "connection", "show", "1", "-o", "text")
	if code != 0 || !strings.Contains(stdout, "host       example.com (confirmed by zoyyad's own lookup)") ||
		!strings.Contains(stdout, "proof        proven") {
		t.Fatalf("show: exit %d\n%s", code, stdout)
	}
	code, stdout, _ = runCmd(t, f.sock, "connection", "show", "ssh", "-o", "json")
	if _, _, _, errCode := envelopeOf(t, stdout); code != 3 || errCode != "CONNECTION_NOT_FOUND" {
		t.Fatalf("show of no program: exit %d %s", code, stdout)
	}
}

// helperEnv names the socket a helper process follows connections on.
const helperEnv = "ZOYYA_TEST_FOLLOW_SOCKET"

// TestFollowHelperProcess is not a test: it is the zoyya that
// the tests TestFollowAsAProcess... start, with the real wiring of signals, following
// the connections of the zoyyad on the socket in helperEnv.
func TestFollowHelperProcess(t *testing.T) {
	path := os.Getenv(helperEnv)
	if path == "" {
		t.Skip("run by the tests TestFollowAsAProcess...")
	}
	os.Exit(runWith([]string{"connection", "list", "--follow", "-o", "json"}, os.Stdout, os.Stderr,
		socket{path: path, serverUID: uint32(os.Geteuid())}))
}

// startFollower starts the helper process against f, and returns it with the
// reader of its output.
func startFollower(t *testing.T, f fixture) (*exec.Cmd, *bufio.Reader, *os.File) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFollowHelperProcess$")
	cmd.Env = append(os.Environ(), helperEnv+"="+f.sock.path)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = w, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill() // our own child, by its PID
			_ = cmd.Wait()
		}
	})
	return cmd, bufio.NewReader(r), r
}

// readRow reads the next envelope line and returns the program of its row.
func readRow(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the follower: %v", err)
	}
	var e struct {
		OK   bool `json:"ok"`
		Data struct {
			Program string `json:"program"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(line), &e); err != nil || !e.OK {
		t.Fatalf("line %q: %v", line, err)
	}
	return e.Data.Program
}

// waitExit waits for cmd to end, at most within.
func waitExit(t *testing.T, cmd *exec.Cmd, within time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(within):
		t.Fatalf("the follower did not end within %v", within)
		return nil
	}
}

// A real zoyya process follows new connections as zoyyad records them, and
// Ctrl-C (SIGINT) ends it cleanly: exit 0, with the last envelope written.
func TestFollowAsAProcessEndsOnCtrlC(t *testing.T) {
	f := serve(t)
	logRow(t, f, "/usr/bin/first", "", 1)
	cmd, br, _ := startFollower(t, f)
	if got := readRow(t, br); got != "/usr/bin/first" {
		t.Fatalf("first row %q", got)
	}
	logRow(t, f, "/usr/bin/second", "", 2)
	if got := readRow(t, br); got != "/usr/bin/second" {
		t.Fatalf("new row %q", got)
	}
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := waitExit(t, cmd, 5*time.Second); err != nil {
		t.Fatalf("exit after Ctrl-C: %v", err)
	}
	rest, _ := br.ReadString('\n')
	if !strings.Contains(rest, `"connections":[]`) {
		t.Fatalf("the last envelope: %q", rest)
	}
}

// A real zoyya process whose reader went away ends at its next write, as
// `zoyya connection list --follow | head -n 1` needs.
func TestFollowAsAProcessEndsWhenTheReaderGoesAway(t *testing.T) {
	f := serve(t)
	logRow(t, f, "/usr/bin/first", "", 1)
	cmd, br, r := startFollower(t, f)
	readRow(t, br)
	_ = r.Close()
	logRow(t, f, "/usr/bin/second", "", 2)
	err := waitExit(t, cmd, 5*time.Second)
	if err == nil {
		t.Fatal("the follower exited 0 into a closed pipe")
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGPIPE {
		t.Fatalf("the follower ended by %v, want SIGPIPE", err)
	}
}
