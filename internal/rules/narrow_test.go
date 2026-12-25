package rules

import "testing"

func TestNarrowDestination(t *testing.T) {
	for _, c := range []struct {
		r    Rule
		want bool
	}{
		{Rule{Host: "tracker.example"}, true},
		{Rule{Host: "example.com", Match: MatchExact}, true},
		{Rule{Host: "*.example.com", Match: MatchGlob}, true},
		{Rule{Host: "*"}, false},   // the reader's probe: any host
		{Rule{Host: "com"}, false}, // a whole top-level domain
		{Rule{Host: "*.com", Match: MatchGlob}, false},
		{Rule{Host: "example.*", Match: MatchGlob}, false},
		{Rule{Host: "*.*", Match: MatchGlob}, false},
		{Rule{Host: "^a", Match: MatchRegex}, false}, // a regex cannot be judged
		{Rule{IP: "192.0.2.1"}, true},
		{Rule{IP: "192.0.2.0/24"}, true},
		{Rule{IP: "192.0.0.0/23"}, false},
		{Rule{IP: "0.0.0.0/1"}, false},
		{Rule{IP: "2001:db8::/64"}, true},
		{Rule{IP: "2001:db8::/63"}, false},
		{Rule{IP: "192.0.2.1-192.0.2.200"}, true},
		{Rule{IP: "10.0.0.0-10.0.9.0"}, false},
		{Rule{Net: NetDNS}, false},
		{Rule{Net: NetLocal}, false},
		{Rule{Port: Port{443, 443}}, false}, // no destination
		{Rule{}, false},
		// A public suffix is a registry, not one owner's domain: every
		// two-label suffix below is on the public suffix list.
		{Rule{Host: "co.uk"}, false},
		{Rule{Host: "github.io"}, false},
		{Rule{Host: "com.au"}, false},
		{Rule{Host: "CO.UK"}, false},
		{Rule{Host: "co.uk."}, false},
		{Rule{Host: "co.uk", Match: MatchExact}, false},
		{Rule{Host: "*.co.uk", Match: MatchGlob}, false},
		{Rule{Host: "*.github.io", Match: MatchGlob}, false},
		{Rule{Host: "blogspot.com"}, false},
		{Rule{Host: "bbc.co.uk"}, true},
		{Rule{Host: "me.github.io"}, true},
		{Rule{Host: "*.bbc.co.uk", Match: MatchGlob}, true},
	} {
		if got := NarrowDestination(c.r); got != c.want {
			t.Errorf("%+v: got %v, want %v", c.r, got, c.want)
		}
	}
}
