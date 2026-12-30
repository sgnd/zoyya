package rules

import "net/netip"

// The standing deny map is the part of the rules the kernel holds while
// zoyyad is gone: deny rules that the connect, send and packet hooks can
// judge from the address, the port and the protocol alone, and that no
// allow can override. A wrong selection would deny at the hook what the
// daemon allows, so every test below is conservative: when in doubt, a
// rule is left out, and the kernel then denies less than the daemon, never
// more.

// Limits of the standing selection. They bound what the kernel map holds.
const (
	// MaxStandingPrefixes is the most address prefixes one rule may take in
	// the map. A range that needs more is left out.
	MaxStandingPrefixes = 64
	// MaxStandingKeys is the most prefixes the map holds, per family.
	MaxStandingKeys = 1024
)

// Allowance is a destination that a switch lets pass while it is on:
// allow-dns (the machine's resolvers), allow-localhost, the allow lists, and
// the allow lists of block-all. The selection counts each as an allow rule
// that ranks before every deny.
type Allowance struct {
	// Prefix is the destination; the zero Prefix is every address.
	Prefix   netip.Prefix
	Port     Port
	Protocol Protocol
}

// StandingSlot is what one held rule asks of a connection to a prefix.
type StandingSlot struct {
	Port     Port
	Protocol Protocol
	// Rule names the held rule, so the log row of a deny can name it.
	Rule RuleRef
}

// StandingEntry is one prefix of the standing deny map and the rules it
// holds. A connection to an address in Prefix whose port and protocol fit
// one slot is denied.
type StandingEntry struct {
	Prefix netip.Prefix
	Slots  []StandingSlot
}

// LeftReason says why a deny rule is not in the standing deny map.
type LeftReason uint8

// The reasons a deny rule is left out.
const (
	// LeftMode: the mode does not fill the map. In this release only
	// silent-deny and block-all would; silent-allow and ask leave it empty.
	LeftMode LeftReason = iota + 1
	// LeftNotPlain: the rule names a program, a group, an identity, a host,
	// a net class, an owner or account, no address, a protocol other than TCP, UDP,
	// ICMP and ICMPv6, or a port with ICMP: the hook cannot judge it.
	LeftNotPlain
	// LeftIncoming: the rule is for incoming connections only; the hooks
	// see outgoing ones.
	LeftIncoming
	// LeftOverridden: an allow or ask rule that ranks before it can match a
	// connection it matches.
	LeftOverridden
	// LeftSwitch: a switch can let pass what it denies.
	LeftSwitch
	// LeftRoom: the map has no room for it.
	LeftRoom
)

var leftNames = [...]string{"", "mode", "not plain", "incoming", "overridden", "switch", "room"}

func (r LeftReason) String() string { return enumName(leftNames[:], uint8(r)) }

// LeftRule is a deny rule that is not held while zoyyad is gone.
type LeftRule struct {
	Rule   RuleRef
	Reason LeftReason
}

// Standing selects the deny rules for the standing deny map, for mode,
// with the active profile and clock of q and the switches that are on.
// held are the map's entries, longest prefix first; left names every deny
// rule that is not held and why. Only silent-deny and block-all fill the
// map: in every other mode held is empty and every deny rule is left.
func (m *Matcher) Standing(mode Mode, q Query, switches []Allowance) (held []StandingEntry, left []LeftRule) {
	if m == nil {
		return nil, nil
	}
	fills := mode == ModeSilentDeny || mode == ModeBlockAll
	var picked []*compiled
	for i := range m.rules {
		d := &m.rules[i]
		rule := &d.ref.Rule
		if rule.Action != ActionDeny || !applies(d, &q) {
			continue
		}
		reason := LeftReason(0)
		switch {
		case !fills:
			reason = LeftMode
		case !plain(rule):
			reason = LeftNotPlain
		case rule.Direction == DirectionIn:
			reason = LeftIncoming
		case m.overridden(d, &q):
			reason = LeftOverridden
		case freedBySwitch(d, switches):
			reason = LeftSwitch
		}
		if reason != 0 {
			left = append(left, LeftRule{d.ref, reason})
			continue
		}
		picked = append(picked, d)
	}
	held, room := pack(picked)
	for _, d := range room {
		left = append(left, LeftRule{d.ref, LeftRoom})
	}
	return held, left
}

// applies reports whether the rule is on, of the active profile, and known
// to be live now. A rule whose life cannot be shown is not held.
func applies(r *compiled, q *Query) bool {
	rule := &r.ref.Rule
	if rule.Off || (rule.Profile != "" && rule.Profile != q.Profile) {
		return false
	}
	if r.life(q) != fitYes {
		return false
	}
	return q.Inactive == nil || !q.Inactive(r.ref)
}

// plain reports whether the hook can judge the rule from the address, the
// port and the protocol alone: it names an address or range and nothing a
// hook cannot see.
func plain(r *Rule) bool {
	return r.IP != "" &&
		(r.Program == "" || r.Program == "*") &&
		r.Group == "" && r.Via == "" && !r.Children && r.Identity == "" && !r.Signed &&
		r.Host == "" && r.Net == NetNone && r.Filter == "" &&
		r.Owner == OwnerAnyone && r.Account == "" && plainProtocol(r)
}

// plainProtocol reports whether the map can hold the rule's protocol and
// port: any protocol, TCP or UDP with any port or a range, or ICMP or
// ICMPv6 with no port.
func plainProtocol(r *Rule) bool {
	if !r.Protocol.Set {
		return true
	}
	switch r.Protocol.Number {
	case ProtocolTCP, ProtocolUDP:
		return true
	case ProtocolICMP, ProtocolICMPv6:
		return r.Port.IsAny()
	}
	return false
}

// overridden reports whether an allow or ask rule that may win over the
// deny d can match a connection d matches. It is conservative: any allow
// or ask of d's tier that ranks before d counts, whatever program, owner or
// life it names, when its destination, port and protocol can overlap d's.
// A rule of the person's own never wins over a managed deny, and a managed
// allow or ask never wins over a deny of the person's own (the stricter
// verdict wins), so only d's tier is read.
func (m *Matcher) overridden(d *compiled, q *Query) bool {
	for i := range m.rules {
		a := &m.rules[i]
		rule := &a.ref.Rule
		if rule.Action != ActionAllow && rule.Action != ActionAsk {
			continue
		}
		if rule.Off || (rule.Profile != "" && rule.Profile != q.Profile) {
			continue
		}
		if rule.Direction == DirectionIn || a.ref.Origin != d.ref.Origin || !a.less(d) {
			continue
		}
		if destOverlaps(a, d) && portsOverlap(rule.Port, d.ref.Rule.Port) && protocolsOverlap(rule.Protocol, d.ref.Rule.Protocol) {
			return true
		}
	}
	return false
}

// destOverlaps reports whether the destination of a can meet d's address
// spec. A host, a net class or no destination counts as able to.
func destOverlaps(a, d *compiled) bool {
	if a.ref.Rule.IP == "" {
		return true
	}
	return rangesOverlap(a.spec, d.spec)
}

func rangesOverlap(a, b ipSpec) bool {
	if a.lo.Is4() != b.lo.Is4() {
		return false
	}
	return a.lo.Compare(b.hi) <= 0 && b.lo.Compare(a.hi) <= 0
}

func portsOverlap(a, b Port) bool {
	if a.IsAny() || b.IsAny() {
		return true
	}
	return a.Lo <= b.Hi && b.Lo <= a.Hi
}

// protocolsOverlap reads ICMP as ICMP and ICMPv6, as a rule does.
func protocolsOverlap(a, b Protocol) bool {
	if !a.Set || !b.Set {
		return true
	}
	icmp := func(n uint8) bool { return n == ProtocolICMP || n == ProtocolICMPv6 }
	return a.Number == b.Number || (icmp(a.Number) && icmp(b.Number))
}

// freedBySwitch reports whether a switch that is on can let pass a
// connection d denies.
func freedBySwitch(d *compiled, switches []Allowance) bool {
	rule := &d.ref.Rule
	for _, s := range switches {
		dest := true
		if s.Prefix.IsValid() {
			p := s.Prefix.Masked()
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			// A mapped prefix shorter than ::ffff:0:0/96 counts as able to
			// meet any address.
			dest = !p.Addr().Is4In6() && rangesOverlap(ipSpec{lo: p.Addr(), hi: lastAddr(p)}, d.spec) || p.Addr().Is4In6()
		}
		if dest && portsOverlap(s.Port, rule.Port) && protocolsOverlap(s.Protocol, rule.Protocol) {
			return true
		}
	}
	return false
}

// pack lays the picked rules out as map entries, in order of precedence.
// A rule that would take too many prefixes, or overfill the map, is not
// packed and is returned in room.
func pack(picked []*compiled) (held []StandingEntry, room []*compiled) {
	entries := map[netip.Prefix][]StandingSlot{}
	var order []netip.Prefix
	keys := map[bool]int{}
	for _, d := range picked {
		prefixes, ok := rangePrefixes(d.spec.lo, d.spec.hi, MaxStandingPrefixes)
		if !ok {
			room = append(room, d)
			continue
		}
		slot := StandingSlot{Port: d.ref.Rule.Port, Protocol: d.ref.Rule.Protocol, Rule: d.ref}
		next, added := place(entries, prefixes, slot)
		if keys[d.spec.lo.Is4()]+len(added) > MaxStandingKeys {
			room = append(room, d)
			continue
		}
		entries = next
		keys[d.spec.lo.Is4()] += len(added)
		order = append(order, added...)
	}
	for _, p := range order {
		held = append(held, StandingEntry{Prefix: p, Slots: entries[p]})
	}
	sortEntries(held)
	return held, room
}

// place adds slot to a copy of entries for each of prefixes: to the
// prefix's own entry, which also takes the slots of every shorter entry
// that covers it, and to every longer entry the prefix covers. It returns
// the copy and the prefixes that are new.
func place(entries map[netip.Prefix][]StandingSlot, prefixes []netip.Prefix, slot StandingSlot) (map[netip.Prefix][]StandingSlot, []netip.Prefix) {
	next := make(map[netip.Prefix][]StandingSlot, len(entries)+len(prefixes))
	for p, s := range entries {
		next[p] = s
	}
	var added []netip.Prefix
	for _, p := range prefixes {
		if _, ok := next[p]; !ok {
			var inherited []StandingSlot
			for q, s := range entries {
				if q.Bits() < p.Bits() && q.Contains(p.Addr()) {
					inherited = append(inherited, s...)
				}
			}
			next[p] = dedupe(inherited)
			added = append(added, p)
		}
	}
	for q, s := range next {
		for _, p := range prefixes {
			if q.Bits() >= p.Bits() && p.Contains(q.Addr()) {
				s = append(s[:len(s):len(s)], slot)
				break
			}
		}
		next[q] = s
	}
	return next, added
}

// dedupe drops a slot of the same rule seen twice, keeping the first.
func dedupe(s []StandingSlot) []StandingSlot {
	var out []StandingSlot
	for _, x := range s {
		seen := false
		for _, y := range out {
			if y.Rule.Origin == x.Rule.Origin && y.Rule.Number == x.Rule.Number {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, x)
		}
	}
	return out
}

// sortEntries orders entries longest prefix first, then by address.
func sortEntries(e []StandingEntry) {
	for i := 1; i < len(e); i++ {
		for j := i; j > 0 && entryLess(e[j], e[j-1]); j-- {
			e[j], e[j-1] = e[j-1], e[j]
		}
	}
}

func entryLess(a, b StandingEntry) bool {
	if a.Prefix.Bits() != b.Prefix.Bits() {
		return a.Prefix.Bits() > b.Prefix.Bits()
	}
	return a.Prefix.Addr().Less(b.Prefix.Addr())
}

// rangePrefixes covers lo to hi, of one family, with the fewest prefixes,
// lowest first. It returns false when that takes more than max.
func rangePrefixes(lo, hi netip.Addr, max int) ([]netip.Prefix, bool) {
	bits := 128
	if lo.Is4() {
		bits = 32
	}
	var out []netip.Prefix
	for lo.IsValid() && lo.Compare(hi) <= 0 {
		if len(out) == max {
			return nil, false
		}
		var p netip.Prefix
		for b := 0; b <= bits; b++ {
			c := netip.PrefixFrom(lo, b)
			if c.Masked().Addr() == lo && lastAddr(c).Compare(hi) <= 0 {
				p = c
				break
			}
		}
		out = append(out, p)
		lo = lastAddr(p).Next()
	}
	return out, true
}
