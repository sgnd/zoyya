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
	} {
		if got := NarrowDestination(c.r); got != c.want {
			t.Errorf("%+v: got %v, want %v", c.r, got, c.want)
		}
	}
}
