package linux

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

func bit(b *[standingPortBytes]byte, port uint16) bool { return b[port>>3]>>(port&7)&1 == 1 }

func TestEncodeStandingKeysAndValues(t *testing.T) {
	tcp := rules.Protocol{Set: true, Number: rules.ProtocolTCP}
	held := []rules.StandingEntry{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Slots: []rules.StandingSlot{
			{Port: rules.Port{Lo: 22, Hi: 23}, Protocol: tcp},
			{Port: rules.Port{Lo: 53, Hi: 53}},
			{Protocol: rules.Protocol{Set: true, Number: rules.ProtocolICMP}},
		}},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Slots: []rules.StandingSlot{{}}},
		{Prefix: netip.MustParsePrefix("2001:db8::1/128"), Slots: []rules.StandingSlot{{Protocol: rules.Protocol{Set: true, Number: rules.ProtocolICMPv6}}}},
	}
	e, err := encodeStanding(held)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := e.v4[standingKey4{Prefixlen: 24, Addr: [4]byte{192, 0, 2, 0}}]
	if !ok || len(e.v4) != 1 {
		t.Fatalf("IPv4 keys %d", len(e.v4))
	}
	if v.All != 0 || v.Icmp != 1 || v.Icmp6 != 1 {
		t.Errorf("all %d icmp %d icmp6 %d", v.All, v.Icmp, v.Icmp6)
	}
	for port, want := range map[uint16][2]bool{21: {false, false}, 22: {true, false}, 23: {true, false}, 24: {false, false}, 53: {true, true}, 0: {false, false}, 65535: {false, false}} {
		if bit(&v.TCP, port) != want[0] || bit(&v.UDP, port) != want[1] {
			t.Errorf("port %d: tcp %v udp %v, want %v", port, bit(&v.TCP, port), bit(&v.UDP, port), want)
		}
	}
	all := e.v6[standingKey6{Prefixlen: 32, Addr: netip.MustParseAddr("2001:db8::").As16()}]
	one := e.v6[standingKey6{Prefixlen: 128, Addr: netip.MustParseAddr("2001:db8::1").As16()}]
	if len(e.v6) != 2 || all.All != 1 || one.All != 0 || one.Icmp != 0 || one.Icmp6 != 1 || bit(&one.TCP, 80) {
		t.Errorf("IPv6 values: all %+v / icmpv6 all %d icmp %d icmp6 %d", all.All, one.All, one.Icmp, one.Icmp6)
	}
	// A TCP rule with no port sets every TCP port.
	e, err = encodeStanding([]rules.StandingEntry{{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Slots: []rules.StandingSlot{{Protocol: tcp}}}})
	v = e.v4[standingKey4{Prefixlen: 32, Addr: [4]byte{192, 0, 2, 1}}]
	if err != nil || !bit(&v.TCP, 0) || !bit(&v.TCP, 65535) || bit(&v.UDP, 1) || v.All != 0 {
		t.Errorf("TCP any port: %v", err)
	}
}

// A selection the maps cannot hold whole is refused, never written in
// part.
func TestEncodeStandingRefusesWhatTheMapsCannotHold(t *testing.T) {
	one := []rules.StandingSlot{{}}
	for name, held := range map[string][]rules.StandingEntry{
		"no rule":     {{Prefix: netip.MustParsePrefix("192.0.2.1/32")}},
		"no prefix":   {{Slots: one}},
		"mapped form": {{Prefix: netip.MustParsePrefix("::ffff:192.0.2.1/128"), Slots: one}},
		"sctp":        {{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Slots: []rules.StandingSlot{{Protocol: rules.Protocol{Set: true, Number: 132}}}}},
	} {
		if _, err := encodeStanding(held); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	var many []rules.StandingEntry
	for i := range standingKeys + 1 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		many = append(many, rules.StandingEntry{Prefix: netip.PrefixFrom(a, 32), Slots: one})
	}
	if _, err := encodeStanding(many); err == nil {
		t.Error("more prefixes than the map holds: encoded")
	}
}

// The selection's bound is the map's, and the C and Go numbers agree.
func TestTheStandingMapNumbersAgree(t *testing.T) {
	if rules.MaxStandingKeys != standingKeys {
		t.Errorf("rules bound %d keys, maps %d", rules.MaxStandingKeys, standingKeys)
	}
	b, err := os.ReadFile(filepath.Join(bpfDir, "sensor.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		fmt.Sprintf("#define STANDING_KEYS %d\n", standingKeys),
		fmt.Sprintf("#define STANDING_PORT_BYTES %d\n", standingPortBytes),
	} {
		if !strings.Contains(src, want) {
			t.Errorf("bpf/sensor.c lacks %q", want)
		}
	}
}

// This release runs silent-allow only, so the standing deny maps stay
// empty: the selection holds nothing in that mode, and the one call that
// writes the maps outside the tests passes nil, before any link attaches.
func TestThisBuildKeepsTheStandingMapEmpty(t *testing.T) {
	m, err := rules.NewMatcher(rules.Set{Rules: []rules.Rule{{Action: rules.ActionDeny, IP: "192.0.2.0/24"}}})
	if err != nil {
		t.Fatal(err)
	}
	held, _ := m.Standing(rules.ModeSilentAllow, rules.Query{Now: time.Now()}, nil)
	e, err := encodeStanding(held)
	if err != nil || len(e.v4) != 0 || len(e.v6) != 0 {
		t.Fatalf("silent-allow encodes %+v, %v; want nothing", e, err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		code := string(b)
		n := strings.Count(code, "syncStanding(") - strings.Count(code, "func syncStanding(")
		calls += n
		if n > 0 && strings.Count(code, "syncStanding(m.standing4, m.standing6, nil)") != n {
			t.Errorf("%s writes the standing deny maps with something other than nil", f)
		}
		if strings.Contains(code, ".Standing(") {
			t.Errorf("%s selects standing rules; this build must not fill the map", f)
		}
	}
	if calls != 1 {
		t.Errorf("%d calls write the standing deny maps, want 1 (Run's, with nil)", calls)
	}
	b, err := os.ReadFile("sensor_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(b)
	run := strings.Index(code, "func (s *Sensor) Run(")
	sync := strings.Index(code, "syncStanding(m.standing4, m.standing6, nil)")
	attach := min(strings.Index(code, "attachTracepoints(coll,"), strings.Index(code, "attach(coll,"))
	if run < 0 || sync < run || attach < 0 || sync > attach {
		t.Errorf("Run empties the standing deny maps at %d, attaches its first link at %d: the maps must be emptied first", sync, attach)
	}
}
