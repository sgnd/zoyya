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

// standingKeys and standingPortBytes are STANDING_KEYS and
// STANDING_PORT_BYTES of bpf/sensor.c; rules.MaxStandingKeys bounds the
// selection to the first.
const (
	standingKeys      = 1024
	standingPortBytes = 8192
)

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

// standingValue mirrors struct standing_value: what a prefix denies.
type standingValue struct {
	All   uint8
	Icmp  uint8
	Icmp6 uint8
	Pad   uint8
	TCP   [standingPortBytes]byte
	UDP   [standingPortBytes]byte
}

// standingEntries are the standing deny map's entries, by family, as the
// programs read them.
type standingEntries struct {
	v4 map[standingKey4]standingValue
	v6 map[standingKey6]standingValue
}

// encodeStanding turns the selection of rules.Standing into map entries:
// each entry's rules merged into one value. It refuses a selection the
// maps cannot hold whole: a rule the value cannot express, or more
// prefixes than a map holds. A refused selection is never written in part.
func encodeStanding(held []rules.StandingEntry) (standingEntries, error) {
	e := standingEntries{v4: map[standingKey4]standingValue{}, v6: map[standingKey6]standingValue{}}
	for _, h := range held {
		if len(h.Slots) == 0 {
			return standingEntries{}, fmt.Errorf("the standing deny entry %s holds no rule", h.Prefix)
		}
		var v standingValue
		for _, s := range h.Slots {
			if err := v.add(s); err != nil {
				return standingEntries{}, fmt.Errorf("the standing deny entry %s: %w", h.Prefix, err)
			}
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

// add merges the rule of s into v, as rules.Rule reads protocol and port:
// no protocol and no port is every connection; ICMP is ICMP and ICMPv6;
// a port with no protocol is that port of TCP and of UDP.
func (v *standingValue) add(s rules.StandingSlot) error {
	ports := s.Port
	if ports.IsAny() {
		ports = rules.Port{Lo: 0, Hi: 65535}
	}
	switch {
	case !s.Protocol.Set && s.Port.IsAny():
		v.All = 1
	case !s.Protocol.Set:
		setPorts(&v.TCP, ports)
		setPorts(&v.UDP, ports)
	case s.Protocol.Number == rules.ProtocolTCP:
		setPorts(&v.TCP, ports)
	case s.Protocol.Number == rules.ProtocolUDP:
		setPorts(&v.UDP, ports)
	case s.Protocol.Number == rules.ProtocolICMP && s.Port.IsAny():
		v.Icmp, v.Icmp6 = 1, 1
	case s.Protocol.Number == rules.ProtocolICMPv6 && s.Port.IsAny():
		v.Icmp6 = 1
	default:
		return fmt.Errorf("protocol %d with port %v cannot be held", s.Protocol.Number, s.Port)
	}
	return nil
}

// setPorts sets the bits of p's ports, bit port % 8 of byte port / 8.
func setPorts(bitmap *[standingPortBytes]byte, p rules.Port) {
	for port := uint32(p.Lo); port <= uint32(p.Hi); port++ {
		bitmap[port>>3] |= 1 << (port & 7)
	}
}
