package linux

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Protocol numbers of the flows the queue takes.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// flow is the addresses of one queued packet: the first of a new flow, as
// conntrack sees it. Src is the local end. An ICMP flow has no ports.
type flow struct {
	Src, Dst netip.AddrPort
	Proto    uint8
}

var errShortPacket = errors.New("the packet is shorter than its headers")

// IPv6 extension headers that parseFlow steps over to reach the transport
// header: hop-by-hop, routing, destination options. A fragment header or
// any other next header ends the walk without ports.
const (
	ip6HopByHop = 0
	ip6Routing  = 43
	ip6DestOpts = 60
	ip6MaxExt   = 8 // more than this many extension headers is not a flow
)

// parseFlow reads the addresses, the protocol and, for TCP and UDP, the
// ports of an IPv4 or IPv6 packet. It reads only what the kernel copied:
// a header cut short is an error, never a guess.
func parseFlow(p []byte) (flow, error) {
	if len(p) < 1 {
		return flow{}, errShortPacket
	}
	var (
		f   flow
		src netip.Addr
		dst netip.Addr
		off int
	)
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return flow{}, errShortPacket
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return flow{}, errShortPacket
		}
		// A fragment other than the first carries no transport header.
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return flow{}, errors.New("a non-first IPv4 fragment")
		}
		f.Proto = p[9]
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
		off = ihl
	case 6:
		if len(p) < 40 {
			return flow{}, errShortPacket
		}
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
		next, at := p[6], 40
		for range ip6MaxExt {
			if next != ip6HopByHop && next != ip6Routing && next != ip6DestOpts {
				break
			}
			if len(p) < at+2 {
				return flow{}, errShortPacket
			}
			next, at = p[at], at+(int(p[at+1])+1)*8
		}
		if next == ip6HopByHop || next == ip6Routing || next == ip6DestOpts {
			return flow{}, errors.New("too many IPv6 extension headers")
		}
		f.Proto, off = next, at
	default:
		return flow{}, errors.New("not an IPv4 or IPv6 packet")
	}
	var sport, dport uint16
	switch f.Proto {
	case protoTCP, protoUDP:
		if len(p) < off+4 {
			return flow{}, errShortPacket
		}
		sport, dport = binary.BigEndian.Uint16(p[off:]), binary.BigEndian.Uint16(p[off+2:])
	case protoICMP, protoICMPv6:
	default:
		return flow{}, errors.New("a protocol the queue does not take")
	}
	f.Src, f.Dst = netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	return f, nil
}
