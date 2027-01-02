//go:build linux || darwin

package daemon

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/wayin"
)

var (
	derpPeer = wayin.Flow{Addr: netip.MustParseAddrPort("203.0.113.9:443"), Protocol: wayin.TCP}
	wgPeer   = wayin.Flow{Addr: netip.MustParseAddrPort("198.51.100.7:51820"), Protocol: wayin.UDP}

	tailscale = wayin.Way{Kind: wayin.Tunnel, Via: wayin.Tun, Interface: "tailscale0", Program: "/usr/sbin/tailscaled",
		Peer: netip.MustParseAddrPort("100.64.0.1:50000"), Peers: []wayin.Flow{derpPeer}}
	kernelWG = wayin.Way{Kind: wayin.Tunnel, Via: wayin.WireGuard, Interface: "wg0",
		Peer: netip.MustParseAddrPort("10.8.0.1:50000"), Peers: []wayin.Flow{wgPeer}}
	cloudflared = wayin.Way{Kind: wayin.Tunnel, Via: wayin.Relay, Program: "/usr/bin/cloudflared",
		Peer: netip.MustParseAddrPort("127.0.0.1:40000"), Unread: true}
)

// guardFx is a store with rules, a person who says yes, and a look that
// gives way for every caller.
func guardFx(t *testing.T, rulesFile string, way wayin.Way) (*fx, *harness, *fakePerson) {
	t.Helper()
	f := newFx(t, fxOpts{rules: rulesFile})
	yes := &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) {
		c.Person = yes
		c.WayIn = func(context.Context, int32) wayin.Way { return way }
	}), nil)
	return f, h, yes
}

func dryRun(req api.Request) api.Request {
	req.DryRun = true
	return req
}

// silent-deny from a session over a tunnel this machine keeps is refused
// while no allow rule lets the tunnel's program reach its peers: in the dry
// run and the real run alike, before a person is asked, and nothing is
// written. The refusal names the rule to add. With that rule in force the
// same change runs, and its answer says the rule keeps the session.
func TestSilentDenyIsRefusedWhileItWouldCutTheSessionsTunnel(t *testing.T) {
	for _, tt := range []struct {
		name      string
		way       wayin.Way
		wantRule  string
		keeps     string // a rule that keeps the tunnel
		keepsNone string // a rule that looks close and does not
	}{
		{"a tun device's program and its peer", tailscale,
			"sudo zoyya rule create --program /usr/sbin/tailscaled --ip 203.0.113.9 --port 443 --protocol tcp --action allow",
			"program = \"/usr/sbin/tailscaled\"\nip = \"203.0.113.9\"\nport = 443\nprotocol = \"tcp\"\naction = \"allow\"\n",
			"program = \"/usr/sbin/tailscaled\"\nip = \"203.0.113.9\"\nport = 443\nprotocol = \"udp\"\naction = \"allow\"\n"},
		// The kernel's WireGuard sends from no program, so only a rule for
		// any program keeps it.
		{"the kernel's WireGuard endpoint", kernelWG,
			"sudo zoyya rule create --ip 198.51.100.7 --port 51820 --protocol udp --action allow",
			"ip = \"198.51.100.7\"\nport = 51820\nprotocol = \"udp\"\naction = \"allow\"\n",
			"program = \"/usr/bin/wg\"\nip = \"198.51.100.7\"\nport = 51820\nprotocol = \"udp\"\naction = \"allow\"\n"},
		// Where no peer could be read, only a rule for the program to
		// anywhere is known to keep it.
		{"a relay whose peers could not be read", cloudflared,
			"sudo zoyya rule create --program /usr/bin/cloudflared --action allow",
			"program = \"/usr/bin/cloudflared\"\naction = \"allow\"\n",
			"program = \"/usr/bin/cloudflared\"\nip = \"203.0.113.9\"\naction = \"allow\"\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, rulesFile := range []string{"mode = \"silent-allow\"\n",
				"mode = \"silent-allow\"\n[[rule]]\n" + tt.keepsNone} {
				f, h, yes := guardFx(t, rulesFile, tt.way)
				before := f.read(config.RulesFile)
				for _, req := range []api.Request{dryRun(setReq("mode", "silent-deny", false)), setReq("mode", "silent-deny", false)} {
					resp := h.mustCall(req)
					wantCode(t, resp, out.LockoutDenied)
					if e := resp.Error; e.Suggestion != tt.wantRule || !strings.Contains(e.Hint, "`"+tt.wantRule+"`") ||
						!strings.Contains(e.Message, "silent-deny") {
						t.Fatalf("refusal %+v; want the rule %q", e, tt.wantRule)
					}
				}
				if len(yes.calls) != 0 {
					t.Errorf("a person was asked for a change that is refused")
				}
				if f.read(config.RulesFile) != before {
					t.Errorf("a refused change wrote the rules file")
				}
			}
			_, h, yes := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\n"+tt.keeps, tt.way)
			d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
			if !d.Changed || d.Strict == nil || !d.Strict.Session.Kept || d.Strict.Session.Way != "tunnel" {
				t.Fatalf("with the rule: %+v", d)
			}
			if len(yes.calls) != 1 {
				t.Errorf("%d person checks; want one", len(yes.calls))
			}
		})
	}
}

// Many peers without a rule: the hint names three rules and counts the rest.
func TestTheRefusalNamesAtMostThreeRules(t *testing.T) {
	way := tailscale
	way.Peers = nil
	for i := range 5 {
		way.Peers = append(way.Peers, wayin.Flow{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 443), Protocol: wayin.TCP})
	}
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n", way)
	resp := h.mustCall(setReq("mode", "silent-deny", false))
	wantCode(t, resp, out.LockoutDenied)
	if n := strings.Count(resp.Error.Hint, "rule create"); n != 3 || !strings.Contains(resp.Error.Hint, "and 2 more") {
		t.Errorf("hint names %d rules: %q", n, resp.Error.Hint)
	}
}

// Setting block-all from a session over a tunnel runs, with a warning: it
// goes back by itself. Its confirmation from that session is refused, since
// no rule passes block-all, and the mode keeps waiting; from a session that
// rides no tunnel it is confirmed.
func TestBlockAllIsNotConfirmedFromInsideATunnel(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n"})
	yes := &fakePerson{yes: true}
	var cur atomic.Pointer[wayin.Way]
	tunnel, local := tailscale, wayin.Way{Kind: wayin.Local}
	cur.Store(&tunnel)
	h := start(t, f.config(func(c *Config) {
		c.Person = yes
		c.WayIn = func(context.Context, int32) wayin.Way { return *cur.Load() }
	}), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "block-all", false)))
	if !d.Changed || d.Waits == nil || d.Strict == nil || !hasText(d.Strict.Warnings, "its confirmation is refused from this session") {
		t.Fatalf("set from a tunnel: %+v", d)
	}
	for _, req := range []api.Request{dryRun(setReq("mode", "block-all", false)), setReq("mode", "block-all", false)} {
		resp := h.mustCall(req)
		wantCode(t, resp, out.LockoutDenied)
		if !strings.Contains(resp.Error.Hint, "console") {
			t.Errorf("hint %q", resp.Error.Hint)
		}
	}
	if sd := decodeData[api.StatusData](t, h.mustCall(request("status", false))); sd.Waits == nil {
		t.Fatalf("a refused confirmation ended the wait")
	}
	cur.Store(&local)
	d = decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "block-all", false)))
	if !d.Changed || d.Waits != nil {
		t.Fatalf("confirmation from the console: %+v", d)
	}
	if sd := decodeData[api.StatusData](t, h.mustCall(request("status", false))); sd.Waits != nil || sd.Mode != "block-all" {
		t.Fatalf("status once confirmed: %+v", sd)
	}
}

// Out of block-all, silent-deny lets more through, so it is not refused
// for the session's tunnel: the answer warns and names the rule.
func TestOutOfBlockAllSilentDenyOnlyWarns(t *testing.T) {
	_, h, _ := guardFx(t, "mode = \"block-all\"\n", tailscale)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
	if !d.Changed || d.Strict == nil || d.Strict.Session.Kept ||
		!hasText(d.Strict.Warnings, "sudo zoyya rule create --program /usr/sbin/tailscaled") {
		t.Fatalf("answer %+v", d)
	}
}

// An allow rule that names the tunnel's program by host name cannot be
// read here: the change runs, and the warning names the rule by address.
func TestAHostRuleForTheTunnelsProgramOnlyWarns(t *testing.T) {
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\nprogram = \"/usr/sbin/tailscaled\"\nhost = \"derp.example\"\naction = \"allow\"\n", tailscale)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
	if !d.Changed || d.Strict == nil || !hasText(d.Strict.Warnings, "names a host") {
		t.Fatalf("answer %+v", d)
	}
}

// A session the look could not read, a session over the network and a
// tunnel whose program could not be read are never refused: the answer
// warns where it cannot tell. Every answer names what the mode cuts and
// what stays, with the switches that are on, and warns about logins that
// need the network.
func TestStrictModesSayWhatTheyCutAndWarn(t *testing.T) {
	cutsText := map[string]string{
		"silent-deny": "every new outgoing connection that no allow rule matches",
		"block-all":   "every new outgoing connection, also one an allow rule matches",
	}
	for _, tt := range []struct {
		name     string
		way      wayin.Way
		mode     string
		settings string
		warn     string // a warning beside the one about logins; "" for none
		stays    []string
	}{
		{"unknown", wayin.Way{Kind: wayin.Unknown, Why: "a process above the caller could not be read"}, "silent-deny", "",
			"a process above the caller could not be read",
			[]string{"connections already open", "incoming connections", "new outgoing connections an allow rule matches",
				"connections to this machine over loopback (allow-localhost)", "DNS to this machine's resolvers (allow-dns)"}},
		{"network, dns off", wayin.Way{Kind: wayin.Network, Interface: "eth0", Peer: netip.MustParseAddrPort("192.0.2.9:50000")},
			"block-all", "allow-dns = \"off\"\n", "",
			[]string{"connections already open", "incoming connections", "connections to this machine over loopback (allow-localhost)"}},
		{"a tun device nobody is seen holding", wayin.Way{Kind: wayin.Tunnel, Via: wayin.Tun, Interface: "tun0", Unread: true},
			"silent-deny", "allow-localhost = \"off\"\n", "could not read where the tunnel connects",
			[]string{"connections already open", "incoming connections", "new outgoing connections an allow rule matches",
				"DNS to this machine's resolvers (allow-dns)"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n", settings: tt.settings})
			yes := &fakePerson{yes: true}
			h := start(t, f.config(func(c *Config) {
				c.Person = yes
				c.WayIn = func(context.Context, int32) wayin.Way { return tt.way }
			}), nil)
			d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", tt.mode, false)))
			s := d.Strict
			if !d.Changed || s == nil || len(s.Cuts) != 1 || !slices.Equal(s.Stays, tt.stays) || s.Session.Way != string(tt.way.Kind) {
				t.Fatalf("answer %+v strict %+v", d, s)
			}
			if want := cutsText[tt.mode]; s.Cuts[0] != want {
				t.Errorf("cuts %q; want %q", s.Cuts[0], want)
			}
			if !hasText(s.Warnings, "LDAP or Kerberos") {
				t.Errorf("no warning about logins that need the network: %q", s.Warnings)
			}
			if tt.warn != "" && !hasText(s.Warnings, tt.warn) {
				t.Errorf("warnings %q; want one with %q", s.Warnings, tt.warn)
			}
			if tt.warn == "" && len(s.Warnings) != 1 {
				t.Errorf("warnings %q; want only the one about logins", s.Warnings)
			}
			if len(yes.calls) != 1 || !strings.Contains(yes.calls[0].Text, "it cuts every new outgoing connection") {
				t.Errorf("the person check does not say what is cut: %+v", yes.calls)
			}
		})
	}
}

// A change out of the strict modes, of another setting, or into the mode
// in force already, says nothing of what is cut and looks at no session; nor does a change into one by a
// caller who may be an agent, which a person makes instead.
func TestOtherChangesSayNothingOfStrictModes(t *testing.T) {
	var looked atomic.Int32
	f := newFx(t, fxOpts{rules: "mode = \"silent-deny\"\n"})
	h := start(t, f.config(func(c *Config) {
		c.Person = &fakePerson{yes: true}
		c.WayIn = func(context.Context, int32) wayin.Way { looked.Add(1); return tailscale }
	}), nil)
	for _, req := range []api.Request{setReq("mode", "silent-deny", false), setReq("mode", "silent-allow", false), setReq("retention", "60d", false)} {
		if d := decodeData[api.ConfigSetData](t, h.mustCall(req)); d.Strict != nil {
			t.Errorf("%s: strict %+v", req.Args, d.Strict)
		}
	}
	wantCode(t, h.mustCall(setReq("mode", "block-all", true)), out.NeedsPerson)
	if n := looked.Load(); n != 0 {
		t.Errorf("the session was looked at %d times", n)
	}
}

// Where some peers of a tunnel could not be read, rules for the peers that
// were read do not keep it: the refusal stands until a rule lets the
// tunnel's program reach anywhere, and names that rule.
func TestATunnelWithUnreadPeersNeedsARuleForItsProgram(t *testing.T) {
	way := tailscale
	way.Unread = true
	const peerRule = "program = \"/usr/sbin/tailscaled\"\nip = \"203.0.113.9\"\nport = 443\nprotocol = \"tcp\"\naction = \"allow\"\n"
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\n"+peerRule, way)
	resp := h.mustCall(setReq("mode", "silent-deny", false))
	wantCode(t, resp, out.LockoutDenied)
	if want := "sudo zoyya rule create --program /usr/sbin/tailscaled --action allow"; resp.Error.Suggestion != want {
		t.Fatalf("suggestion %q; want %q", resp.Error.Suggestion, want)
	}
	_, h, _ = guardFx(t, "mode = \"silent-allow\"\n[[rule]]\nprogram = \"/usr/sbin/tailscaled\"\naction = \"allow\"\n", way)
	if d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false))); !d.Strict.Session.Kept || !d.Strict.Session.PeersUnread {
		t.Fatalf("with a rule for the program: %+v", d.Strict.Session)
	}
}

// A WireGuard endpoint on loopback passes by allow-localhost before any
// rule, as the judge lets it; with the switch off it needs its rule.
func TestALoopbackPeerPassesByAllowLocalhost(t *testing.T) {
	way := kernelWG
	way.Peers = []wayin.Flow{{Addr: netip.MustParseAddrPort("127.0.0.1:51820"), Protocol: wayin.UDP}}
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n", way)
	if d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false))); !d.Strict.Session.Kept {
		t.Fatalf("allow-localhost on: %+v", d.Strict.Session)
	}
	f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n", settings: "allow-localhost = \"off\"\n"})
	h = start(t, f.config(func(c *Config) {
		c.Person = &fakePerson{yes: true}
		c.WayIn = func(context.Context, int32) wayin.Way { return way }
	}), nil)
	wantCode(t, h.mustCall(setReq("mode", "silent-deny", false)), out.LockoutDenied)
}

// An allow rule by host name for any program could cover the kernel's
// WireGuard, which sends from no program: it is trusted with a warning.
func TestAHostRuleForAnyProgramOnlyWarns(t *testing.T) {
	for _, program := range []string{"", "program = \"*\"\n"} {
		_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\n"+program+"host = \"vpn.example\"\naction = \"allow\"\n", kernelWG)
		d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
		if !d.Changed || !hasText(d.Strict.Warnings, "names a host") {
			t.Fatalf("%q: answer %+v", program, d.Strict)
		}
	}
}

// For a tunnel with a program, a host rule for any program says nothing
// about that tunnel: silent-deny stays refused until a rule names it.
func TestAHostRuleForAnyProgramDoesNotCoverATunnelWithAProgram(t *testing.T) {
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\nhost = \"pypi.org\"\naction = \"allow\"\n", tailscale)
	resp := h.mustCall(setReq("mode", "silent-deny", false))
	wantCode(t, resp, out.LockoutDenied)
	if want := "sudo zoyya rule create --program /usr/sbin/tailscaled --ip 203.0.113.9 --port 443 --protocol tcp --action allow"; resp.Error.Suggestion != want {
		t.Fatalf("suggestion %q; want %q", resp.Error.Suggestion, want)
	}
}

// The confirmation of block-all from a session the look could not read is
// refused, the safer side; setting it says so beforehand.
func TestBlockAllIsNotConfirmedFromAnUnreadSession(t *testing.T) {
	unknown := wayin.Way{Kind: wayin.Unknown, Why: "a process above the caller could not be read"}
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n", unknown)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "block-all", false)))
	if d.Waits == nil || !hasText(d.Strict.Warnings, "confirm it at the console") {
		t.Fatalf("set: %+v", d.Strict)
	}
	resp := h.mustCall(setReq("mode", "block-all", false))
	wantCode(t, resp, out.LockoutDenied)
	if resp.Error.Hint != "confirm it at the console" || !strings.Contains(resp.Error.Message, unknown.Why) {
		t.Fatalf("refusal %+v", resp.Error)
	}
}

// A caller without admin rights is not looked at, in a dry run or a real
// run: only a person with admin rights can make the change.
func TestACallerWithoutAdminRightsIsNotLookedAt(t *testing.T) {
	var looked atomic.Int32
	f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n"})
	h := start(t, f.config(func(c *Config) {
		c.PeerOf = asUID(1000)
		c.Person = &fakePerson{yes: true}
		c.WayIn = func(context.Context, int32) wayin.Way { looked.Add(1); return tailscale }
	}), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(dryRun(setReq("mode", "silent-deny", false))))
	if d.Strict == nil || d.Strict.Session.Way != "unknown" {
		t.Fatalf("dry run: %+v", d.Strict)
	}
	if resp := h.mustCall(setReq("mode", "silent-deny", false)); resp.OK {
		t.Fatal("a caller without admin rights set silent-deny")
	}
	if n := looked.Load(); n != 0 {
		t.Errorf("the session of a caller without admin rights was looked at %d times", n)
	}
}

// Only a rule that lets the tunnel's own flows out counts for it: not one
// that denies, is off, or is meant for other programs. silent-deny stays
// refused beside each of them.
func TestARuleThatDoesNotLetTheTunnelOutDoesNotCount(t *testing.T) {
	const tailscaled = "program = \"/usr/sbin/tailscaled\"\n"
	for _, tt := range []struct {
		name string
		way  wayin.Way
		rule string
	}{
		{"a deny rule for its program", tailscale, tailscaled + "action = \"deny\"\n"},
		{"a host rule that denies", tailscale, tailscaled + "host = \"derp.example\"\naction = \"deny\"\n"},
		{"a host rule that is off", tailscale, tailscaled + "host = \"derp.example\"\naction = \"allow\"\nenabled = false\n"},
		{"a host rule for its program through another", tailscale,
			tailscaled + "via = \"/usr/bin/curl\"\nhost = \"derp.example\"\naction = \"allow\"\n"},
		{"a host rule for a group, beside the kernel's WireGuard", kernelWG,
			"group = \"system\"\nhost = \"vpn.example\"\naction = \"allow\"\n"},
		{"a host rule for a program, beside the kernel's WireGuard", kernelWG,
			"program = \"/usr/bin/curl\"\nhost = \"vpn.example\"\naction = \"allow\"\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, h, _ := guardFx(t, "mode = \"silent-allow\"\n[[rule]]\n"+tt.rule, tt.way)
			if n := len(f.cfg.Current().Local().Rules); n != 1 {
				t.Fatalf("%d rules in force; want the one of the test", n)
			}
			wantCode(t, h.mustCall(setReq("mode", "silent-deny", false)), out.LockoutDenied)
		})
	}
}

// A managed allow rule by host counts as a local one does: it is trusted
// with a warning.
func TestAManagedHostRuleOnlyWarns(t *testing.T) {
	set, err := rules.ParseAs([]byte("[[rule]]\nhost = \"vpn.example\"\naction = \"allow\"\n"), rules.OriginManaged)
	if err != nil {
		t.Fatal(err)
	}
	policy := &managedPolicy{}
	policy.set(config.Managed{Rules: set})
	f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n", managed: policy})
	h := start(t, f.config(func(c *Config) {
		c.Person = &fakePerson{yes: true}
		c.WayIn = func(context.Context, int32) wayin.Way { return kernelWG }
	}), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
	if !d.Changed || !hasText(d.Strict.Warnings, "names a host") {
		t.Fatalf("answer %+v", d.Strict)
	}
}

// A rule counts for the tunnel only while it is in force: in the profile in
// use, and before its end time.
func TestARuleOfAnotherProfileOrTimeDoesNotCount(t *testing.T) {
	for _, tt := range []struct {
		name, rule string
		keeps      bool
	}{
		{"of the profile in use", "profile = \"work\"\n", true},
		{"of another profile", "profile = \"home\"\n", false},
		{"before its end time", "expires = \"2099-01-01T00:00:00Z\"\n", true},
		{"past its end time", "expires = \"2020-01-01T00:00:00Z\"\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFx(t, fxOpts{settings: "profile = \"work\"\n",
				rules: "mode = \"silent-allow\"\n[[rule]]\nprogram = \"/usr/sbin/tailscaled\"\naction = \"allow\"\n" + tt.rule})
			h := start(t, f.config(func(c *Config) {
				c.Person = &fakePerson{yes: true}
				c.WayIn = func(context.Context, int32) wayin.Way { return tailscale }
			}), nil)
			resp := h.mustCall(setReq("mode", "silent-deny", false))
			if !tt.keeps {
				wantCode(t, resp, out.LockoutDenied)
				return
			}
			if d := decodeData[api.ConfigSetData](t, resp); !d.Changed || !d.Strict.Session.Kept {
				t.Fatalf("answer %+v", d.Strict)
			}
		})
	}
}

// A tunnel's program with no connection open now has no peer to check, so
// only a rule for the program alone is known to keep it.
func TestATunnelWithNoPeerNowNeedsARuleForItsProgram(t *testing.T) {
	way := tailscale
	way.Peers = nil
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n", way)
	resp := h.mustCall(setReq("mode", "silent-deny", false))
	wantCode(t, resp, out.LockoutDenied)
	if want := "sudo zoyya rule create --program /usr/sbin/tailscaled --action allow"; resp.Error.Suggestion != want {
		t.Fatalf("suggestion %q; want %q", resp.Error.Suggestion, want)
	}
}

// A WireGuard interface whose endpoints were read only in part cannot be
// checked: the change runs with a warning, and does not say it is kept.
func TestWireGuardEndpointsReadInPartOnlyWarn(t *testing.T) {
	way := kernelWG
	way.Unread = true
	_, h, _ := guardFx(t, "mode = \"silent-allow\"\n", way)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-deny", false)))
	if !d.Changed || d.Strict.Session.Kept || !hasText(d.Strict.Warnings, "could not read where the tunnel connects") {
		t.Fatalf("answer %+v", d.Strict)
	}
}

func hasText(lines []string, part string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, part) })
}
