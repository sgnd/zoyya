package rules

import "strings"

// The widest destination a rule for every program may name and still count
// as narrow: an IPv4 range of 256 addresses (a /24) and an IPv6 /64, the
// usual size of one network. With at most MaxRules rules, narrow IPv4 rules
// cover at most 20,000 /24s, about 0.1% of the IPv4 space.
const (
	NarrowIPv4Bits = 8
	NarrowIPv6Bits = 64
)

// NarrowDestination reports whether the destination of r is one host, one
// domain below a top-level domain, or an address range no wider than
// NarrowIPv4Bits or NarrowIPv6Bits. Everything else is wide: no
// destination, any host (*), a top-level domain, a glob whose last two
// labels are not plain, a regular expression (its width cannot be judged),
// and a network class (DNS servers, the local network and the rest).
func NarrowDestination(r Rule) bool {
	switch {
	case r.IP != "":
		spec, msg := parseIPSpec(r.IP)
		if msg != "" {
			return false
		}
		limit := NarrowIPv6Bits
		if spec.lo.Is4() {
			limit = NarrowIPv4Bits
		}
		return addrWidth(spec.lo, spec.hi) <= limit
	case r.Host == "" || r.Host == "*":
		return false
	}
	switch r.Match {
	case MatchExact:
		return true
	case MatchDomain, MatchGlob:
		labels := strings.Split(strings.ToLower(r.Host), ".")
		if len(labels) < 2 {
			return false
		}
		for _, l := range labels[len(labels)-2:] {
			if l == "" || strings.ContainsAny(l, "*?") {
				return false
			}
		}
		return true
	}
	return false
}
