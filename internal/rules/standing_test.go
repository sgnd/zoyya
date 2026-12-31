package rules

import (
	"net/netip"
	"testing"
	"time"
)

func standingOf(t *testing.T, mode Mode, switches []Allowance, sets ...Set) ([]StandingEntry, []LeftRule) {
	t.Helper()
	m, err := NewMatcher(sets...)
	if err != nil {
		t.Fatal(err)
	}
	return m.Standing(mode, Query{Now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}, switches)
}

func local(rules ...Rule) Set { return Set{Rules: rules} }

func managed(rules ...Rule) Set {
	for i := range rules {
		rules[i].Origin = OriginManaged
	}
	return Set{Rules: rules}
}

func deny(ip string) Rule { return Rule{Action: ActionDeny, IP: ip} }

func leftReason(t *testing.T, left []LeftRule, number int) LeftReason {
	t.Helper()
	for _, l := range left {
		if l.Rule.Number == number {
			return l.Reason
		}
	}
	return 0
}

func prefixes(held []StandingEntry) []string {
	var out []string
	for _, e := range held {
		out = append(out, e.Prefix.String())
	}
	return out
}

// The release runs silent-allow only, and the map must then stay empty:
// a kernel that denies while zoyyad is gone would deny what the daemon of
// this release allows.
func TestStandingIsEmptyOutsideTheFillingModes(t *testing.T) {
	for _, mode := range []Mode{"", ModeSilentAllow, ModeAsk} {
		held, left := standingOf(t, mode, nil, local(deny("192.0.2.0/24"), deny("2001:db8::1")))
		if len(held) != 0 {
			t.Errorf("mode %q: held %v, want none", mode, prefixes(held))
		}
		if len(left) != 2 || left[0].Reason != LeftMode || left[1].Reason != LeftMode {
			t.Errorf("mode %q: left %v, want both rules for the mode", mode, left)
		}
	}
}

func TestStandingHoldsAPlainDeny(t *testing.T) {
	for _, mode := range []Mode{ModeSilentDeny, ModeBlockAll} {
		held, left := standingOf(t, mode, nil, local(Rule{Action: ActionDeny, IP: "192.0.2.0/24", Direction: DirectionOut, Port: Port{443, 443}, Protocol: Protocol{true, ProtocolTCP}}))
		if len(left) != 0 || len(held) != 1 || held[0].Prefix != netip.MustParsePrefix("192.0.2.0/24") {
			t.Fatalf("mode %s: held %v left %v", mode, prefixes(held), left)
		}
		s := held[0].Slots
		if len(s) != 1 || s[0].Port != (Port{443, 443}) || s[0].Protocol != (Protocol{true, ProtocolTCP}) || s[0].Rule.Number != 1 {
			t.Fatalf("slots %+v", s)
		}
	}
}

// The plan's case: with allow-dns on, the daemon lets a query to the
// resolver pass, so a deny of the resolver must not be held by the kernel.
func TestStandingLeavesOutADenyOfAResolverWithAllowDNS(t *testing.T) {
	resolver := netip.MustParsePrefix("8.8.8.8/32")
	allowDNS := []Allowance{
		{Prefix: resolver, Port: Port{53, 53}, Protocol: Protocol{true, ProtocolUDP}},
		{Prefix: resolver, Port: Port{53, 53}, Protocol: Protocol{true, ProtocolTCP}},
	}
	held, left := standingOf(t, ModeSilentDeny, allowDNS, local(deny("8.8.8.8"), deny("8.8.0.0/16"), deny("192.0.2.1")))
	if r := leftReason(t, left, 1); r != LeftSwitch {
		t.Errorf("deny of the resolver: %v, want left for the switch", r)
	}
	if r := leftReason(t, left, 2); r != LeftSwitch {
		t.Errorf("deny of a range with the resolver: %v, want left for the switch", r)
	}
	if got := prefixes(held); len(got) != 1 || got[0] != "192.0.2.1/32" {
		t.Errorf("held %v, want only 192.0.2.1/32", got)
	}
	// A deny of the resolver on another port does not meet the switch.
	held, _ = standingOf(t, ModeSilentDeny, allowDNS, local(Rule{Action: ActionDeny, IP: "8.8.8.8", Port: Port{443, 443}}))
	if len(held) != 1 {
		t.Errorf("deny of the resolver's port 443 with allow-dns: held %v, want it", prefixes(held))
	}
	// allow-localhost given as a mapped prefix still meets an IPv4 deny.
	_, left = standingOf(t, ModeSilentDeny, []Allowance{{Prefix: netip.MustParsePrefix("::ffff:127.0.0.0/104")}}, local(deny("127.0.0.53")))
	if r := leftReason(t, left, 1); r != LeftSwitch {
		t.Errorf("deny of loopback with allow-localhost: %v, want left for the switch", r)
	}
}

// The plan's case: the hooks see outgoing traffic only, so an incoming
// deny is never held, while an outgoing or any deny is.
func TestStandingLeavesOutAnIncomingDeny(t *testing.T) {
	held, left := standingOf(t, ModeSilentDeny, nil, local(
		Rule{Action: ActionDeny, IP: "192.0.2.1", Direction: DirectionIn},
		Rule{Action: ActionDeny, IP: "192.0.2.2", Direction: DirectionOut},
		Rule{Action: ActionDeny, IP: "192.0.2.3", Direction: DirectionAny},
	))
	if r := leftReason(t, left, 1); r != LeftIncoming {
		t.Errorf("incoming deny: %v, want left as incoming", r)
	}
	if got := prefixes(held); len(got) != 2 || got[0] != "192.0.2.2/32" || got[1] != "192.0.2.3/32" {
		t.Errorf("held %v", got)
	}
}

func TestStandingLeavesOutWhatTheHookCannotJudge(t *testing.T) {
	cases := []Rule{
		{Action: ActionDeny, IP: "192.0.2.1", Program: "/usr/bin/curl"},
		{Action: ActionDeny, IP: "192.0.2.1", Group: GroupSystem},
		{Action: ActionDeny, IP: "192.0.2.1", Owner: OwnerMe},
		{Action: ActionDeny, IP: "192.0.2.1", Account: "1000"},
		{Action: ActionDeny, IP: "192.0.2.1", Signed: true},
		{Action: ActionDeny, Host: "example.com"},
		{Action: ActionDeny, Net: NetLocal},
		{Action: ActionDeny},
	}
	for i, r := range cases {
		held, left := standingOf(t, ModeSilentDeny, nil, local(r))
		if len(held) != 0 || leftReason(t, left, 1) != LeftNotPlain {
			t.Errorf("case %d: held %v left %v, want left as not plain", i, prefixes(held), left)
		}
	}
}

func TestStandingLeavesOutADenyAnAllowCanOverride(t *testing.T) {
	cases := []struct {
		name  string
		sets  []Set
		held  bool
		which int
	}{
		{"a more specific allow inside the range", []Set{local(deny("192.0.2.0/24"), Rule{Action: ActionAllow, IP: "192.0.2.7"})}, false, 1},
		{"an allow by host name", []Set{local(deny("192.0.2.1"), Rule{Action: ActionAllow, Host: "example.com", Priority: true})}, false, 1},
		{"an allow for a program, ranked first", []Set{local(deny("192.0.2.1"), Rule{Action: ActionAllow, IP: "192.0.2.1", Program: "/usr/bin/curl"})}, false, 1},
		{"an ask ranked first", []Set{local(deny("192.0.2.0/24"), Rule{Action: ActionAsk, IP: "192.0.2.9"})}, false, 1},
		{"an allow of another range", []Set{local(deny("192.0.2.0/24"), Rule{Action: ActionAllow, IP: "198.51.100.1"})}, true, 1},
		{"an allow of another port", []Set{local(Rule{Action: ActionDeny, IP: "192.0.2.1", Port: Port{22, 22}}, Rule{Action: ActionAllow, IP: "192.0.2.1", Port: Port{443, 443}})}, true, 1},
		{"an incoming allow", []Set{local(deny("192.0.2.0/24"), Rule{Action: ActionAllow, IP: "192.0.2.7", Direction: DirectionIn})}, true, 1},
		{"an allow that ranks after the deny", []Set{local(deny("192.0.2.1"), Rule{Action: ActionAllow, IP: "192.0.2.0/24"})}, true, 1},
		{"a local allow under a managed deny", []Set{managed(deny("192.0.2.0/24")), local(Rule{Action: ActionAllow, IP: "192.0.2.7"})}, true, 1},
		{"a managed allow before a managed deny", []Set{managed(deny("192.0.2.0/24"), Rule{Action: ActionAllow, IP: "192.0.2.7"})}, false, 1},
		{"a hide rule decides nothing", []Set{local(deny("192.0.2.0/24"), Rule{Action: ActionHide, IP: "192.0.2.7"})}, true, 1},
	}
	for _, c := range cases {
		held, left := standingOf(t, ModeSilentDeny, nil, c.sets...)
		if got := len(held) != 0; got != c.held {
			t.Errorf("%s: held %v left %v, want held %v", c.name, prefixes(held), left, c.held)
		}
		if !c.held && leftReason(t, left, c.which) != LeftOverridden {
			t.Errorf("%s: left %v, want rule %d overridden", c.name, left, c.which)
		}
	}
}

func TestStandingReadsProfileLifeAndOff(t *testing.T) {
	past := Expiry{Kind: ExpiresAt, End: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	future := Expiry{Kind: ExpiresAt, End: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	held, left := standingOf(t, ModeSilentDeny, nil, local(
		Rule{Action: ActionDeny, IP: "192.0.2.1", Off: true},
		Rule{Action: ActionDeny, IP: "192.0.2.2", Profile: "work"},
		Rule{Action: ActionDeny, IP: "192.0.2.3", Expires: past},
		Rule{Action: ActionDeny, IP: "192.0.2.4", Expires: future},
	))
	if got := prefixes(held); len(got) != 1 || got[0] != "192.0.2.4/32" || len(left) != 0 {
		t.Errorf("held %v left %v, want only the live rule of no profile", got, left)
	}
}

// The kernel's look-up returns the longest prefix only, so a longer entry
// carries the slots of every shorter entry that covers it.
func TestStandingLongerPrefixCarriesTheShorterRules(t *testing.T) {
	held, _ := standingOf(t, ModeSilentDeny, nil, local(
		Rule{Action: ActionDeny, IP: "10.0.0.0/8"},
		Rule{Action: ActionDeny, IP: "10.1.2.3", Port: Port{22, 22}},
	))
	if len(held) != 2 || held[0].Prefix.String() != "10.1.2.3/32" || held[1].Prefix.String() != "10.0.0.0/8" {
		t.Fatalf("held %v", prefixes(held))
	}
	if len(held[0].Slots) != 2 || len(held[1].Slots) != 1 {
		t.Fatalf("slots %+v / %+v, want the /32 to carry the /8's rule", held[0].Slots, held[1].Slots)
	}
	// The same when the shorter rule is packed after the longer one.
	held, _ = standingOf(t, ModeSilentDeny, nil, local(
		Rule{Action: ActionDeny, IP: "10.1.2.3", Port: Port{22, 22}},
		Rule{Action: ActionDeny, IP: "10.0.0.0/8", Port: Port{80, 80}},
	))
	if len(held) != 2 || len(held[0].Slots) != 2 {
		t.Fatalf("held %+v", held)
	}
}

func TestStandingSplitsARangeIntoPrefixes(t *testing.T) {
	held, _ := standingOf(t, ModeSilentDeny, nil, local(deny("192.0.2.1-192.0.2.6")))
	want := []string{"192.0.2.1/32", "192.0.2.6/32", "192.0.2.2/31", "192.0.2.4/31"}
	got := prefixes(held)
	if len(got) != len(want) {
		t.Fatalf("held %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("held %v, want %v", got, want)
		}
	}
	// A range that needs too many prefixes is left out for room.
	_, left := standingOf(t, ModeSilentDeny, nil, local(deny("2001:db8::1-2001:db8::ffff:ffff:ffff:fffe")))
	if r := leftReason(t, left, 1); r != LeftRoom {
		t.Errorf("wide ragged range: %v, want left for room", r)
	}
}

func TestStandingLeavesOutAProtocolTheMapCannotHold(t *testing.T) {
	cases := map[string]struct {
		rule Rule
		held bool
	}{
		"tcp range":       {Rule{Action: ActionDeny, IP: "192.0.2.1", Port: Port{1, 1024}, Protocol: Protocol{true, ProtocolTCP}}, true},
		"udp":             {Rule{Action: ActionDeny, IP: "192.0.2.1", Protocol: Protocol{true, ProtocolUDP}}, true},
		"icmp":            {Rule{Action: ActionDeny, IP: "192.0.2.1", Protocol: Protocol{true, ProtocolICMP}}, true},
		"icmpv6":          {Rule{Action: ActionDeny, IP: "2001:db8::1", Protocol: Protocol{true, ProtocolICMPv6}}, true},
		"port, any proto": {Rule{Action: ActionDeny, IP: "192.0.2.1", Port: Port{22, 22}}, true},
		"sctp":            {Rule{Action: ActionDeny, IP: "192.0.2.1", Protocol: Protocol{true, 132}}, false},
	}
	for name, c := range cases {
		held, left := standingOf(t, ModeSilentDeny, nil, local(c.rule))
		if got := len(held) == 1; got != c.held {
			t.Errorf("%s: held %v left %v, want held %v", name, prefixes(held), left, c.held)
		}
		if !c.held && leftReason(t, left, 1) != LeftNotPlain {
			t.Errorf("%s: left %v, want not plain", name, left)
		}
	}
}

func TestRangePrefixesCoversExactly(t *testing.T) {
	cases := [][2]string{{"0.0.0.0", "255.255.255.255"}, {"10.0.0.0", "10.0.0.0"}, {"::", "::3"}, {"255.255.255.254", "255.255.255.255"}}
	for _, c := range cases {
		lo, hi := netip.MustParseAddr(c[0]), netip.MustParseAddr(c[1])
		ps, ok := rangePrefixes(lo, hi, 64)
		if !ok || len(ps) == 0 || ps[0].Addr() != lo || lastAddr(ps[len(ps)-1]) != hi {
			t.Errorf("%v: %v %v", c, ps, ok)
		}
	}
}
