//go:build linux || darwin

package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The hash the sensor gives reaches the rule: an allow with a hash ends when
// the file changes or has no hash yet, and a deny does not.
func TestDecideByChecksum(t *testing.T) {
	pinned := strings.Repeat("ab", 32)
	for _, tt := range []struct {
		name, action, hash string
		mode               rules.Mode
		want               sensor.Verdict
	}{
		{"allow, the file", "allow", pinned, rules.ModeSilentDeny, sensor.Accept},
		{"allow, changed", "allow", strings.Repeat("cd", 32), rules.ModeSilentDeny, sensor.Drop},
		{"allow, not hashed yet", "allow", "", rules.ModeSilentDeny, sensor.Drop},
		{"deny, the file", "deny", pinned, rules.ModeSilentAllow, sensor.Drop},
		{"deny, changed", "deny", strings.Repeat("cd", 32), rules.ModeSilentAllow, sensor.Drop},
		{"deny, not hashed yet", "deny", "", rules.ModeSilentAllow, sensor.Drop},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &Observer{Rules: rulesFrom(t, "[[rule]]\nprogram = \"/usr/bin/curl\"\nidentity = \"sha256:"+pinned+"\"\naction = \""+tt.action+"\"\n"),
				Policy: func() Policy { return Policy{Mode: tt.mode} }}
			ev := sensor.Event{Seen: time.Now(), Process: sensor.ProcessKey{PID: 42, Start: 7}, IP: netip.MustParseAddr("192.0.2.1"),
				Port: 443, Protocol: 6, NamesWhole: true, Program: sensor.Program{Path: "/usr/bin/curl", Why: sensor.WhyProven, Hash: tt.hash}}
			if got := o.Decide(ev).Verdict; got != tt.want {
				t.Errorf("Decide = %v, want %v", got, tt.want)
			}
		})
	}
}

// A hash moves no tier: an allow with one is a person's, and so is an edit
// of the hash. The person sees the hash in the command.
func TestRuleWithAChecksumStaysThePersons(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(nil), nil)
	id := "sha256:" + strings.Repeat("ab", 32)
	resp := h.mustCall(createReq(true, map[string]string{"program": "/usr/bin/curl", "identity": id, "host": "a.example", "action": "allow"}))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "--identity "+id) {
		t.Errorf("hint %q", resp.Error.Hint)
	}
	wantCode(t, h.mustCall(editReq(true, "deny-curl", map[string]string{"identity": id})), out.NeedsPerson)
	if f.read(config.RulesFile) != twoRules {
		t.Fatal("a refused change wrote rules.toml")
	}
}

// An allow rule with a hash does not show that the session's tunnel is
// kept: what the tunnel's file holds is not known to the check.
func TestAnAllowByChecksumDoesNotKeepTheTunnel(t *testing.T) {
	for _, dest := range []string{"", "host = \"derp.example\"\n"} {
		_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\nprogram = \"/usr/sbin/tailscaled\"\nidentity = \"sha256:"+
			strings.Repeat("ab", 32)+"\"\n"+dest+"action = \"allow\"\n", tailscale)
		wantCode(t, h.mustCall(setReq("mode", "silent-deny", false)), out.LockoutDenied)
	}
}
