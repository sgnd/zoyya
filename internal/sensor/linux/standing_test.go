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

func TestEncodeStandingKeysAndSlots(t *testing.T) {
	held := []rules.StandingEntry{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Slots: []rules.StandingSlot{
			{Port: rules.Port{Lo: 22, Hi: 22}, Protocol: rules.Protocol{Set: true, Number: rules.ProtocolTCP}, Rule: rules.RuleRef{Number: 3}},
			{Rule: rules.RuleRef{Number: 7, Origin: rules.OriginManaged}},
		}},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Slots: []rules.StandingSlot{{Rule: rules.RuleRef{Number: 1}}}},
	}
	e, err := encodeStanding(held)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := e.v4[standingKey4{Prefixlen: 24, Addr: [4]byte{192, 0, 2, 0}}]
	if !ok || len(e.v4) != 1 {
		t.Fatalf("IPv4 entries %+v", e.v4)
	}
	want := standingValue{}
	want.Slots[0] = standingSlot{Rule: 3, PortLo: 22, PortHi: 22, Protocol: rules.ProtocolTCP, Flags: slotUsed | slotProtocol}
	want.Slots[1] = standingSlot{Rule: 7 | slotManaged, Flags: slotUsed}
	if v != want {
		t.Fatalf("value %+v, want %+v", v, want)
	}
	k6 := standingKey6{Prefixlen: 32, Addr: netip.MustParseAddr("2001:db8::").As16()}
	if v6, ok := e.v6[k6]; !ok || len(e.v6) != 1 || v6.Slots[0].Flags != slotUsed || v6.Slots[1].Flags != 0 {
		t.Fatalf("IPv6 entries %+v", e.v6)
	}
}

// A selection the maps cannot hold whole is refused, never written in
// part.
func TestEncodeStandingRefusesWhatTheMapsCannotHold(t *testing.T) {
	nine := make([]rules.StandingSlot, standingSlots+1)
	for name, held := range map[string][]rules.StandingEntry{
		"too many slots": {{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Slots: nine}},
		"no slot":        {{Prefix: netip.MustParsePrefix("192.0.2.1/32")}},
		"no prefix":      {{Slots: nine[:1]}},
		"mapped form":    {{Prefix: netip.MustParsePrefix("::ffff:192.0.2.1/128"), Slots: nine[:1]}},
	} {
		if _, err := encodeStanding(held); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	var many []rules.StandingEntry
	for i := range standingKeys + 1 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		many = append(many, rules.StandingEntry{Prefix: netip.PrefixFrom(a, 32), Slots: nine[:1]})
	}
	if _, err := encodeStanding(many); err == nil {
		t.Error("more prefixes than the map holds: encoded")
	}
}

// The selection's bounds are the map's, and the C and Go numbers agree.
func TestTheStandingMapNumbersAgree(t *testing.T) {
	if rules.MaxStandingSlots != standingSlots || rules.MaxStandingKeys != standingKeys {
		t.Errorf("rules bounds %d slots %d keys, maps %d and %d", rules.MaxStandingSlots, rules.MaxStandingKeys, standingSlots, standingKeys)
	}
	b, err := os.ReadFile(filepath.Join(bpfDir, "sensor.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		fmt.Sprintf("#define STANDING_SLOTS %d\n", standingSlots),
		fmt.Sprintf("#define STANDING_KEYS %d\n", standingKeys),
		fmt.Sprintf("#define SLOT_USED %d ", slotUsed),
		fmt.Sprintf("#define SLOT_PROTOCOL %d ", slotProtocol),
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
