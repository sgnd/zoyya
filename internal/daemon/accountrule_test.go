//go:build linux || darwin

package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// agentTable knows the login agent, user id 1001, with subordinate ids.
func agentTable(t *testing.T) *account.Table {
	t.Helper()
	dir := t.TempDir()
	passwd, subuid := filepath.Join(dir, "passwd"), filepath.Join(dir, "subuid")
	for path, text := range map[string]string{passwd: "agent:x:1001:1001::/h:/bin/sh\n", subuid: "agent:200000:65536\ngone:300000:65536\nroot:400000:65536\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return account.NewTable(passwd, subuid)
}

// The user id of an event is a fact only when a process of an account
// stands behind it: a flow joined to none carries user id 0, which must not
// read as root.
func TestBuildKnowsTheAccountOnlyOfAProcess(t *testing.T) {
	proc := sensor.ProcessKey{PID: 42, Start: 7}
	for _, tt := range []struct {
		name  string
		ev    sensor.Event
		known bool
	}{
		{"a process", sensor.Event{Process: proc, UID: 1001}, true},
		{"a process of root", sensor.Event{Process: proc}, true},
		{"no process", sensor.Event{}, false},
		{"a kernel thread", sensor.Event{Process: proc, KernelThread: true}, false},
	} {
		tt.ev.IP = netip.MustParseAddr("192.0.2.1")
		if c := build(tt.ev, nil); c.UIDKnown != tt.known || (tt.known && (c.UID != tt.ev.UID || c.Login != tt.ev.UID)) {
			t.Errorf("%s: user id %d, login %d, known %v", tt.name, c.UID, c.Login, c.UIDKnown)
		}
	}
	facts := fakeFacts{servers: []netip.Addr{nfsServer}, hostNS: buildHostNS}
	if c := build(kernelEvent(), facts); !c.UIDKnown || c.UID != 0 {
		t.Errorf("the kernel's own mount: %+v, want user id 0", c)
	}
}

// Two accounts get different verdicts for one program and address: a deny
// by account holds that account alone, its containers too, and a flow whose
// account is not known; an allow lets only that account pass.
func TestDecideByAccount(t *testing.T) {
	ev := func(uid uint32) sensor.Event {
		return sensor.Event{Seen: time.Now(), Process: sensor.ProcessKey{PID: 42, Start: 7}, UID: uid, IP: netip.MustParseAddr("192.0.2.1"),
			Port: 443, Protocol: 6, NamesWhole: true, Program: sensor.Program{Path: "/usr/bin/curl", Why: sensor.WhyProven}}
	}
	unknown := ev(0)
	unknown.Process = sensor.ProcessKey{}
	for _, tt := range []struct {
		name, action string
		mode         rules.Mode
		ev           sensor.Event
		want         sensor.Verdict
	}{
		{"deny, the account", "deny", rules.ModeSilentAllow, ev(1001), sensor.Drop},
		{"deny, another account", "deny", rules.ModeSilentAllow, ev(1000), sensor.Accept},
		{"deny, root", "deny", rules.ModeSilentAllow, ev(0), sensor.Accept},
		{"deny, a container of the account", "deny", rules.ModeSilentAllow, ev(200005), sensor.Drop},
		{"deny, a container of an owner not known", "deny", rules.ModeSilentAllow, ev(300005), sensor.Drop},
		{"deny, a container of the system", "deny", rules.ModeSilentAllow, ev(400005), sensor.Accept},
		{"deny, not known", "deny", rules.ModeSilentAllow, unknown, sensor.Drop},
		{"allow, the account", "allow", rules.ModeSilentDeny, ev(1001), sensor.Accept},
		{"allow, another account", "allow", rules.ModeSilentDeny, ev(1000), sensor.Drop},
		{"allow, a container of the account", "allow", rules.ModeSilentDeny, ev(200005), sensor.Drop},
		{"allow, a container of an owner not known", "allow", rules.ModeSilentDeny, ev(300005), sensor.Drop},
		{"allow, a container of the system", "allow", rules.ModeSilentDeny, ev(400005), sensor.Drop},
		{"allow, not known", "allow", rules.ModeSilentDeny, unknown, sensor.Drop},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &Observer{Rules: rulesFrom(t, "[[rule]]\naccount = \"1001\"\naction = \""+tt.action+"\"\n"),
				Policy: func() Policy { return Policy{Mode: tt.mode} }, Accounts: agentTable(t)}
			if got := o.Decide(tt.ev).Verdict; got != tt.want {
				t.Errorf("Decide = %v, want %v", got, tt.want)
			}
		})
	}
}

// --account takes a login name or a user id, and the rule holds the id. It
// moves no tier: an allow is a person's, a wide deny too, a narrow deny an
// agent's, and so is no edit of it.
func TestRuleCreateAndEditByAccount(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), func(s *Server) { s.accounts = agentTable(t) })
	d := decodeData[api.RuleWriteData](t, h.mustCall(createReq(true, map[string]string{"account": "agent", "host": "a.example", "action": "deny"})))
	if got := f.read(config.RulesFile); !strings.Contains(got, "account = \"1001\"\n") {
		t.Fatalf("rules.toml = %q", got)
	}
	wantCode(t, h.mustCall(createReq(true, map[string]string{"account": "0", "host": "a.example", "action": "deny"})), "")
	before := f.read(config.RulesFile)
	for _, fields := range []map[string]string{
		{"account": "agent", "host": "a.example", "action": "allow"},
		{"account": "agent", "program": "/usr/bin/curl", "host": "a.example", "action": "allow"},
		{"account": "agent", "action": "deny"},
	} {
		resp := h.mustCall(createReq(true, fields))
		wantCode(t, resp, out.NeedsPerson)
		if !strings.Contains(resp.Error.Hint, "--account 1001") {
			t.Errorf("%v: hint %q", fields, resp.Error.Hint)
		}
	}
	for _, v := range []string{"agent", "0", ""} {
		wantCode(t, h.mustCall(editReq(true, d.Rules[0].ID, map[string]string{"account": v})), out.NeedsPerson)
	}
	for _, v := range []string{"bob", "-1", "01001", "4294967295", "99999999999"} {
		wantCode(t, h.mustCall(createReq(true, map[string]string{"account": v, "host": "a.example", "action": "deny"})), out.RuleInvalid)
	}
	// An empty account on create is a value that went missing, not a rule for
	// every account; on edit it clears the field (above).
	wantCode(t, h.mustCall(createReq(true, map[string]string{"account": "", "host": "a.example", "action": "deny"})), out.CodeUsage)
	if f.read(config.RulesFile) != before {
		t.Fatal("a refused change wrote rules.toml")
	}
}

// With the person's yes an edit moves the rule to another account, and its
// undo names the one before.
func TestRuleEditByAccountHasAnExactUndo(t *testing.T) {
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), func(s *Server) { s.accounts = agentTable(t) })
	d := decodeData[api.RuleWriteData](t, h.mustCall(editReq(false, "deny-curl", map[string]string{"account": "agent"})))
	if d.Undo[0] != "sudo zoyya rule edit deny-curl --account ''" || !strings.Contains(f.read(config.RulesFile), "account = \"1001\"") {
		t.Fatalf("undo %q, file %q", d.Undo, f.read(config.RulesFile))
	}
	wantCode(t, h.mustCall(editReq(false, "deny-curl", map[string]string{"account": ""})), "")
	if f.read(config.RulesFile) != twoRules {
		t.Fatalf("after the undo: %q", f.read(config.RulesFile))
	}
}

// An allow rule by account does not show that the session's tunnel is kept:
// the account the tunnel runs as is not known to the check.
func TestAnAllowByAccountDoesNotKeepTheTunnel(t *testing.T) {
	for _, dest := range []string{"", "host = \"derp.example\"\n"} {
		_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\nprogram = \"/usr/sbin/tailscaled\"\naccount = \"1001\"\n"+dest+"action = \"allow\"\n", tailscale)
		wantCode(t, h.mustCall(setReq("mode", "silent-deny", false)), out.LockoutDenied)
	}
}
