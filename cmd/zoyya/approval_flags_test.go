//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/presence"
)

// confirmRulesText holds a protected allow rule (1), a deny rule (2) and four
// allow rules (3-6).
var confirmRulesText = "[[rule]]\nid = \"allow-kept\"\nhost = \"kept.example\"\naction = \"allow\"\nprotected = true\n\n" +
	"[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n" +
	strings.Repeat("\n[[rule]]\nhost = \"a.example\"\naction = \"allow\"\n", 4)

// allApprovalFlags are every approval flag, with JSON output.
var allApprovalFlags = []string{"--yes", "--allow-dangerous", "--reveal", "-o", "json"}

// confirmCommands are a real command for each confirm tier, and the safety
// tier, which has no check yet (TIER_MISSING).
var confirmCommands = []struct {
	tier string
	args []string
	want string
}{
	{"protected", []string{"rule", "edit", "1", "--note", "x"}, "NEEDS_PERSON"},
	{"protected mark", []string{"rule", "edit", "1", "--protected=false"}, "NEEDS_PERSON"},
	{"protected remove", []string{"rule", "remove", "1"}, "NEEDS_PERSON"},
	{"dangerous", []string{"rule", "remove", "3", "4", "5", "6"}, "NEEDS_PERSON"},
	{"person", []string{"rule", "edit", "3", "--host", "b.example"}, "NEEDS_PERSON"},
	{"safety", []string{"config", "set", "retention", "1h"}, ""},
}

func readRules(t *testing.T, f fixture) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.files, config.RulesFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkStopped checks one answer: not run, the wanted code, rules.toml the
// same, and no hint that sends the caller to a flag alone.
func checkStopped(t *testing.T, f fixture, tier string, args []string, want, before string, code int, stdout string) {
	t.Helper()
	ok, _, _, errCode := envelopeOf(t, stdout)
	if ok || code == 0 {
		t.Errorf("%s: %v ran: %s", tier, args, stdout)
		return
	}
	if want != "" && errCode != want {
		t.Errorf("%s: %v: code %s; want %s", tier, args, errCode, want)
	}
	if strings.Contains(stdout, "run it again with --") {
		t.Errorf("%s: the hint sends the caller to a flag: %s", tier, stdout)
	}
	if got := readRules(t, f); got != before {
		t.Fatalf("%s: rules.toml changed:\n%s", tier, got)
	}
}

// TestConfirmTiersFollowThePersonCheck runs real commands through the CLI
// and a real zoyyad that finds an AI agent above the caller, with --yes,
// --allow-dangerous and --reveal set. Each confirm tier answers
// NEEDS_PERSON (the safety tier, which has no check yet, TIER_MISSING),
// rules.toml stays the same, and the hint names the person.
func TestConfirmTiersFollowThePersonCheck(t *testing.T) {
	f := serveWith(t, confirmRulesText, func(int32) (string, bool) { return "claude", true }, nil)
	before := readRules(t, f)
	for _, c := range confirmCommands {
		code, stdout, _ := runCmd(t, f.sock, append(c.args, allApprovalFlags...)...)
		checkStopped(t, f, c.tier, c.args, c.want, before, code, stdout)
	}
}

// noTerminalCheck is the person check where no person can answer: the
// caller has no terminal.
type noTerminalCheck struct{}

func (noTerminalCheck) Confirm(context.Context, presence.Challenge) (presence.Kind, error) {
	return presence.None, fmt.Errorf("%w: no terminal", presence.ErrNoCheck)
}

func (noTerminalCheck) Describe(context.Context) presence.Info {
	return presence.Info{Kind: presence.None}
}

// confirmHelperEnv names the socket, the account of zoyyad and the
// arguments of the helper process.
const (
	confirmSocketEnv = "ZOYYA_TEST_CONFIRM_SOCKET"
	confirmUIDEnv    = "ZOYYA_TEST_CONFIRM_UID"
	confirmArgsEnv   = "ZOYYA_TEST_CONFIRM_ARGS"
)

// TestConfirmHelperProcess is not a test: it is the zoyya that
// TestConfirmTiersNeedThePersonWithNoTerminal starts with an empty
// environment, in a session of its own, with no terminal.
func TestConfirmHelperProcess(t *testing.T) {
	path := os.Getenv(confirmSocketEnv)
	if path == "" {
		t.Skip("run by TestConfirmTiersNeedThePersonWithNoTerminal")
	}
	uid, _ := strconv.ParseUint(os.Getenv(confirmUIDEnv), 10, 32)
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv(confirmArgsEnv)), &args); err != nil {
		os.Exit(99)
	}
	os.Exit(runWith(args, os.Stdout, os.Stderr, socket{path: path, serverUID: uint32(uid)}))
}

// TestConfirmTiersNeedThePersonWithNoTerminal runs real commands as a
// detached zoyya process with an empty environment (no agent marker) and no
// terminal, against a real zoyyad that finds no agent above it. With every
// approval flag set, each confirm tier answers NEEDS_PERSON once the person
// check cannot run, rules.toml stays the same, and the hint names the way a
// script makes a planned change.
func TestConfirmTiersNeedThePersonWithNoTerminal(t *testing.T) {
	f := serveWith(t, confirmRulesText, func(int32) (string, bool) { return "", true }, noTerminalCheck{})
	before := readRules(t, f)
	for _, c := range confirmCommands {
		args, _ := json.Marshal(append(c.args, allApprovalFlags...))
		cmd := exec.Command("env", "-i",
			confirmSocketEnv+"="+f.sock.path,
			confirmUIDEnv+"="+strconv.FormatUint(uint64(f.sock.serverUID), 10),
			confirmArgsEnv+"="+string(args),
			os.Args[0], "-test.run=^TestConfirmHelperProcess$")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		var o bytes.Buffer
		cmd.Stdout = &o
		err := cmd.Run()
		code := 0
		if ee, isExit := err.(*exec.ExitError); isExit {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code == 99 {
			t.Fatal("the helper did not read its arguments")
		}
		stdout := o.String()
		if i := strings.IndexByte(stdout, '{'); i > 0 {
			stdout = stdout[i:] // anything the test binary printed first
		}
		if j := strings.LastIndexByte(stdout, '}'); j >= 0 {
			stdout = stdout[:j+1]
		}
		checkStopped(t, f, c.tier, c.args, c.want, before, code, stdout)
		if c.want == "NEEDS_PERSON" && c.tier != "person" && !strings.Contains(stdout, "editing rules.toml as root") {
			t.Errorf("%s: the hint does not name the planned-change way: %s", c.tier, stdout)
		}
	}
}
