package linux

import (
	"fmt"

	"github.com/sgnd/zoyya/internal/rules"
)

// The standing deny map, by family (bpf/sensor.c, standing4 and
// standing6): the deny rules the hooks apply whether zoyyad runs or not.
const (
	standing4Name = "standing4"
	standing6Name = "standing6"
)

// standingSlots and standingKeys are STANDING_SLOTS and STANDING_KEYS of
// bpf/sensor.c; rules.MaxStandingSlots and rules.MaxStandingKeys bound the
// selection to them.
const (
	standingSlots = 8
	standingKeys  = 4096
)

// The flags of a standing slot: SLOT_USED and SLOT_PROTOCOL of
// bpf/sensor.c.
const (
	slotUsed     = 1
	slotProtocol = 2
)

// slotManaged marks the rule number of a managed rule in a slot.
const slotManaged = 1 << 31

// standingKey4 and standingKey6 mirror struct standing_key4 and
// standing_key6: a prefix length, then the address in network byte order.
type standingKey4 struct {
	Prefixlen uint32
	Addr      [4]byte
}

type standingKey6 struct {
	Prefixlen uint32
	Addr      [16]byte
}

// standingSlot mirrors struct standing_slot.
type standingSlot struct {
	Rule     uint32
	PortLo   uint16
	PortHi   uint16
	Protocol uint8
	Flags    uint8
	Pad      uint16
}

// standingValue mirrors struct standing_value.
type standingValue struct {
	Slots [standingSlots]standingSlot
}

// standingEntries are the standing deny map's entries, by family, as the
// programs read them.
type standingEntries struct {
	v4 map[standingKey4]standingValue
	v6 map[standingKey6]standingValue
}

// encodeStanding turns the selection of rules.Standing into map entries.
// It refuses a selection the maps cannot hold whole: an entry with more
// slots than a value has, or more prefixes than a map holds. A refused
// selection is never written in part.
func encodeStanding(held []rules.StandingEntry) (standingEntries, error) {
	e := standingEntries{v4: map[standingKey4]standingValue{}, v6: map[standingKey6]standingValue{}}
	for _, h := range held {
		if len(h.Slots) == 0 || len(h.Slots) > standingSlots {
			return standingEntries{}, fmt.Errorf("the standing deny entry %s holds %d rules, not 1 to %d", h.Prefix, len(h.Slots), standingSlots)
		}
		var v standingValue
		for i, s := range h.Slots {
			v.Slots[i] = encodeSlot(s)
		}
		p := h.Prefix.Masked()
		switch {
		case !p.IsValid():
			return standingEntries{}, fmt.Errorf("the standing deny entry %v has no prefix", h.Prefix)
		case p.Addr().Is4():
			e.v4[standingKey4{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As4()}] = v
		case p.Addr().Is4In6():
			return standingEntries{}, fmt.Errorf("the standing deny entry %s is IPv4 in IPv6 form", h.Prefix)
		default:
			e.v6[standingKey6{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}] = v
		}
	}
	if len(e.v4) > standingKeys || len(e.v6) > standingKeys {
		return standingEntries{}, fmt.Errorf("the standing deny map holds %d and %d prefixes, more than %d", len(e.v4), len(e.v6), standingKeys)
	}
	return e, nil
}

func encodeSlot(s rules.StandingSlot) standingSlot {
	out := standingSlot{Rule: uint32(s.Rule.Number), PortLo: s.Port.Lo, PortHi: s.Port.Hi, Flags: slotUsed}
	if s.Rule.Origin == rules.OriginManaged {
		out.Rule |= slotManaged
	}
	if s.Protocol.Set {
		out.Protocol = s.Protocol.Number
		out.Flags |= slotProtocol
	}
	return out
}
