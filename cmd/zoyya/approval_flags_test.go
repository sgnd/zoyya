//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
)

// TestAnAgentWithEveryApprovalFlagOpensNoConfirmTier runs real commands
// through the CLI and a real zoyyad that finds an AI agent above the caller.
// With --yes, --allow-dangerous and --reveal all set, every confirm tier
// stops with NEEDS_PERSON (the safety tier, which has no check yet, with
// TIER_MISSING), rules.toml does not change, and the hint sends the agent to
// its person, never to a flag.
func TestAnAgentWithEveryApprovalFlagOpensNoConfirmTier(t *testing.T) {
	rulesText := "[[rule]]\nid = \"allow-kept\"\nhost = \"kept.example\"\naction = \"allow\"\nprotected = true\n\n" +
		"[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n" +
		strings.Repeat("\n[[rule]]\nhost = \"a.example\"\naction = \"allow\"\n", 4)
	f := serveWith(t, rulesText, func(int32) (string, bool) { return "claude", true })
	all := []string{"--yes", "--allow-dangerous", "--reveal", "-o", "json"}
	read := func() string {
		b, err := os.ReadFile(filepath.Join(f.files, config.RulesFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := read()
	for _, c := range []struct {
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
	} {
		code, stdout, stderr := runCmd(t, f.sock, append(c.args, all...)...)
		ok, _, _, errCode := envelopeOf(t, stdout)
		if ok || code == 0 {
			t.Errorf("%s: %v ran for an agent with every flag: %s %s", c.tier, c.args, stdout, stderr)
			continue
		}
		if c.want != "" && errCode != c.want {
			t.Errorf("%s: %v: code %s; want %s", c.tier, c.args, errCode, c.want)
		}
		if strings.Contains(stdout, "run it again with --") {
			t.Errorf("%s: the hint tells the agent to add a flag: %s", c.tier, stdout)
		}
		if got := read(); got != before {
			t.Fatalf("%s: rules.toml changed:\n%s", c.tier, got)
		}
	}
}
