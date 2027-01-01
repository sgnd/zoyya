//go:build linux || darwin

package daemon

import (
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/out"
	"net/netip"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// modeFacts names one resolver of the machine.
type modeFacts struct{ fakeFacts }

var modeResolver = netip.MustParseAddr("192.0.2.53")

func (modeFacts) Resolver(ip netip.Addr) bool { return ip == modeResolver }

func modeEvent(ip string, port uint16, proto uint8) sensor.Event {
	return sensor.Event{Seen: time.Now(), UID: 1000, IP: netip.MustParseAddr(ip), Port: port, Protocol: proto,
		NamesWhole: true, Program: sensor.Program{Path: "/usr/bin/curl", Why: sensor.WhyProven}}
}

// Each mode decides what no rule does: silent-allow lets it pass,
// silent-deny holds it back. block-all holds back everything, also what
// a rule allows. In every mode the switches that are on let their
// destinations pass, before any rule: allow-dns port 53 of the machine's
// resolvers, allow-localhost loopback.
func TestEachModeDecidesWhatNoRuleDoes(t *testing.T) {
	const src = "[[rule]]\nip = \"192.0.2.10\"\naction = \"allow\"\n" +
		"[[rule]]\nip = \"192.0.2.66\"\naction = \"deny\"\n" +
		"[[rule]]\nip = \"192.0.2.53\"\naction = \"deny\"\n"
	allowed, denied, other := modeEvent("192.0.2.10", 443, 6), modeEvent("192.0.2.66", 443, 6), modeEvent("192.0.2.1", 443, 6)
	dns, dnsTCP, notDNS := modeEvent("192.0.2.53", 53, 17), modeEvent("192.0.2.53", 53, 6), modeEvent("192.0.2.53", 443, 6)
	otherDNS := modeEvent("198.51.100.1", 53, 17)
	lo4, lo6 := modeEvent("127.0.0.1", 8080, 6), modeEvent("::1", 8080, 6)
	both := func(m rules.Mode) Policy { return Policy{Mode: m, AllowDNS: true, AllowLocalhost: true} }
	for _, tt := range []struct {
		name string
		p    Policy
		ev   sensor.Event
		want sensor.Verdict
	}{
		{"silent-allow, no rule", Policy{Mode: rules.ModeSilentAllow}, other, sensor.Accept},
		{"silent-allow, deny rule", Policy{Mode: rules.ModeSilentAllow}, denied, sensor.Drop},
		{"silent-deny, no rule", Policy{Mode: rules.ModeSilentDeny}, other, sensor.Drop},
		{"silent-deny, allow rule", Policy{Mode: rules.ModeSilentDeny}, allowed, sensor.Accept},
		{"silent-deny, deny rule", Policy{Mode: rules.ModeSilentDeny}, denied, sensor.Drop},
		{"block-all, no rule", Policy{Mode: rules.ModeBlockAll}, other, sensor.Drop},
		{"block-all, allow rule", Policy{Mode: rules.ModeBlockAll}, allowed, sensor.Drop},
		{"block-all, dns with allow-dns", both(rules.ModeBlockAll), dns, sensor.Accept},
		{"block-all, dns over tcp with allow-dns", both(rules.ModeBlockAll), dnsTCP, sensor.Accept},
		{"block-all, a resolver's other port", both(rules.ModeBlockAll), notDNS, sensor.Drop},
		{"block-all, port 53 of no resolver", both(rules.ModeBlockAll), otherDNS, sensor.Drop},
		{"block-all, dns with allow-dns off", Policy{Mode: rules.ModeBlockAll, AllowLocalhost: true}, dns, sensor.Drop},
		{"block-all, loopback with allow-localhost", both(rules.ModeBlockAll), lo4, sensor.Accept},
		{"block-all, loopback v6 with allow-localhost", both(rules.ModeBlockAll), lo6, sensor.Accept},
		{"block-all, loopback with allow-localhost off", Policy{Mode: rules.ModeBlockAll, AllowDNS: true}, lo4, sensor.Drop},
		{"silent-deny, a switch passes before a deny rule", both(rules.ModeSilentDeny), dns, sensor.Accept},
		{"silent-allow, a switch passes before a deny rule", both(rules.ModeSilentAllow), dns, sensor.Accept},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p
			o := &Observer{Rules: rulesFrom(t, src), Facts: modeFacts{}, Policy: func() Policy { return p }}
			if got := o.Decide(tt.ev).Verdict; got != tt.want {
				t.Errorf("Decide = %v, want %v", got, tt.want)
			}
		})
	}
}

// The row of a connection says what decided it, by the same steps as the
// queue: the switch (list), the rule, or the mode, and the mode in force.
func TestTheRowNamesWhatDecidedIt(t *testing.T) {
	const src = "[[rule]]\nip = \"192.0.2.10\"\naction = \"allow\"\n"
	for _, tt := range []struct {
		name              string
		p                 Policy
		ev                sensor.Event
		verdict, by, mode string
	}{
		{"silent-allow by mode", Policy{Mode: rules.ModeSilentAllow}, modeEvent("192.0.2.1", 443, 6), "allow", "mode", "silent-allow"},
		{"silent-deny by mode", Policy{Mode: rules.ModeSilentDeny}, modeEvent("192.0.2.1", 443, 6), "deny", "mode", "silent-deny"},
		{"silent-deny by rule", Policy{Mode: rules.ModeSilentDeny}, modeEvent("192.0.2.10", 443, 6), "allow", "rule", "silent-deny"},
		{"block-all over a rule", Policy{Mode: rules.ModeBlockAll}, modeEvent("192.0.2.10", 443, 6), "deny", "mode", "block-all"},
		{"block-all, a switch", Policy{Mode: rules.ModeBlockAll, AllowDNS: true}, modeEvent("192.0.2.53", 53, 17), "allow", "list", "block-all"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p
			o := &Observer{Rules: rulesFrom(t, src), Facts: modeFacts{}, Policy: func() Policy { return p }}
			out, _ := o.decide(tt.ev, time.Now(), false, nil)
			r := o.rowOf(tt.ev, out)
			if r.Verdict != tt.verdict || r.DecidedBy != tt.by || r.Mode != tt.mode {
				t.Errorf("row %s by %s in %s, want %s by %s in %s", r.Verdict, r.DecidedBy, r.Mode, tt.verdict, tt.by, tt.mode)
			}
		})
	}
}

// The sensor holds the fail state of the policy: closed for the strict
// fail mode, with the switches as its allow list.
func TestTheObserverTellsTheFailState(t *testing.T) {
	o := &Observer{}
	if got := o.FailState(); got != (sensor.FailState{}) {
		t.Fatalf("no policy: %+v, want open", got)
	}
	o.Policy = func() Policy {
		return Policy{Mode: rules.ModeBlockAll, FailClosed: true, AllowDNS: true}
	}
	if got := o.FailState(); got != (sensor.FailState{Closed: true, AllowDNS: true, DropUndecided: true}) {
		t.Fatalf("%+v", got)
	}
	// block-all before its confirmation: the fail action of the mode that
	// comes back, and no undecided flow passes while zoyyad runs.
	o.Policy = func() Policy { return Policy{Mode: rules.ModeBlockAll} }
	if got := o.FailState(); got != (sensor.FailState{DropUndecided: true}) {
		t.Fatalf("while block-all waits: %+v", got)
	}
	o.Policy = func() Policy { return Policy{Mode: rules.ModeSilentDeny, FailClosed: true} }
	if got := o.FailState(); got != (sensor.FailState{Closed: true, DropUndecided: true}) {
		t.Fatalf("silent-deny: %+v", got)
	}
	o.Policy = func() Policy { return Policy{Mode: rules.ModeSilentAllow} }
	if got := o.FailState(); got != (sensor.FailState{}) {
		t.Fatalf("silent-allow: %+v", got)
	}
}

// Changes that cut the network for every program are person tier, as a
// wide deny rule is: an agent cannot set a strict mode or turn a switch of
// the fail allow list off. Nothing is written.
func TestAnAgentCannotCutTheNetwork(t *testing.T) {
	for _, c := range []struct{ key, value string }{
		{"mode", "silent-deny"}, {"mode", "block-all"}, {"allow-dns", "off"}, {"allow-localhost", "off"},
	} {
		f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n"})
		h := start(t, f.config(nil), nil)
		before, beforeSet := f.read(config.RulesFile), f.read(config.SettingsFile)
		wantCode(t, h.mustCall(setReq(c.key, c.value, true)), out.NeedsPerson)
		if f.read(config.RulesFile) != before || f.read(config.SettingsFile) != beforeSet {
			t.Errorf("%s %s: a refused change wrote a file", c.key, c.value)
		}
	}
}
