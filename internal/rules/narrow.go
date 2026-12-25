package rules

import (
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// The widest destination a rule for every program may name and still count
// as narrow: an IPv4 range of 256 addresses (a /24) and an IPv6 /64, the
// usual size of one network. With at most MaxRules rules, narrow IPv4 rules
// cover at most 20,000 /24s, about 0.1% of the IPv4 space.
const (
	NarrowIPv4Bits = 8
	NarrowIPv6Bits = 64
)

// NarrowDestination reports whether the destination of r is one host, one
// domain below a public suffix, or an address range no wider than
// NarrowIPv4Bits or NarrowIPv6Bits. Everything else is wide: no
// destination, any host (*), a top-level domain or other public suffix
// (co.uk, github.io: a registry of many owners, from the public suffix
// list), a glob whose plain labels are fewer than two or a public suffix, a regular expression (its width cannot be judged),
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
	host := strings.ToLower(r.Host)
	labels := strings.Split(host, ".")
	switch r.Match {
	case MatchExact:
		// One machine name with no dot is one host; a name with dots must
		// not be a public suffix.
		return len(labels) == 1 || !publicSuffix(host)
	case MatchDomain, MatchGlob:
		// The plain labels after the last one with a wildcard.
		plain := labels
		for i, l := range labels {
			if strings.ContainsAny(l, "*?") {
				plain = labels[i+1:]
			}
		}
		if len(plain) < 2 || slices.Contains(plain, "") {
			return false
		}
		return !publicSuffix(strings.Join(plain, "."))
	}
	return false
}

// publicSuffix reports whether name is itself a public suffix: on the
// list, ICANN or private section, or a single label (the list's default).
func publicSuffix(name string) bool {
	ps, _ := publicsuffix.PublicSuffix(name)
	return ps == name
}
