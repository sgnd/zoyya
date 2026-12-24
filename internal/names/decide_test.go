package names

import (
	"math/rand"
	"net/netip"
	"slices"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

func matcher(t *testing.T, src string) *rules.Matcher {
	t.Helper()
	set, err := rules.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	m, err := rules.NewMatcher(set)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// conn is a connection whose names are all of them (NoHost).
func conn() rules.Connection {
	return rules.Connection{Direction: rules.DirectionOut, Program: rules.Program{Path: "/usr/bin/curl"}, ParentsKnown: true,
		IP: netip.MustParseAddr("192.0.2.10"), Port: 443, Protocol: rules.ProtocolTCP, NoHost: true}
}

// partial is conn when a name of its address may be missing.
func partial() rules.Connection {
	c := conn()
	c.NoHost = false
	return c
}

func cand(host string, own, confirmed bool) Candidate {
	return Candidate{Name: sensor.Name{Host: host, Own: own, TTL: 60}, Confirmed: confirmed}
}

const (
	allowHost = "[[rule]]\nhost = \"allowed.example\"\naction = \"allow\"\n"
	denyHost  = "[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n"
	askHost   = "[[rule]]\nhost = \"asked.example\"\naction = \"ask\"\n"
	denyAddr  = "[[rule]]\nip = \"192.0.2.10\"\naction = \"deny\"\n"
	allowAddr = "[[rule]]\nip = \"192.0.2.10\"\naction = \"allow\"\n"
)

func TestDecide(t *testing.T) {
	tests := []struct {
		name      string
		rules     string
		names     []Candidate
		matched   bool
		verdict   rules.Action
		host      string
		confirmed bool
		waived    bool
		lookups   []string
	}{
		{"no name: by address", denyAddr, nil, true, rules.ActionDeny, "", false, false, nil},
		{"an unconfirmed name never allows", allowHost, []Candidate{cand("allowed.example", true, false)},
			false, 0, "allowed.example", false, true, []string{"allowed.example"}},
		{"the address decides in its place", "[[rule]]\nhost = \"allowed.example\"\naction = \"allow\"\n[[rule]]\nport = 443\naction = \"deny\"\n",
			[]Candidate{cand("allowed.example", true, false)},
			true, rules.ActionDeny, "allowed.example", false, true, []string{"allowed.example"}},
		{"an allow by address needs no name", allowHost + allowAddr, []Candidate{cand("allowed.example", true, false)},
			true, rules.ActionAllow, "allowed.example", false, false, nil},
		{"a confirmed own name allows", allowHost, []Candidate{cand("allowed.example", true, true)},
			true, rules.ActionAllow, "allowed.example", true, false, nil},
		{"an unconfirmed name denies at once", denyHost, []Candidate{cand("bad.example", true, false)},
			true, rules.ActionDeny, "bad.example", false, false, nil},
		{"an unconfirmed name asks at once", askHost, []Candidate{cand("asked.example", false, false)},
			true, rules.ActionAsk, "asked.example", false, false, nil},
		{"another program's name holds back over a confirmed allow", allowHost + denyHost,
			[]Candidate{cand("allowed.example", false, true), cand("bad.example", false, false)},
			true, rules.ActionDeny, "bad.example", false, false, nil},
		{"a confirmed own name wins over other programs' names", allowHost + denyHost,
			[]Candidate{cand("allowed.example", true, true), cand("bad.example", false, false)},
			true, rules.ActionAllow, "allowed.example", true, false, nil},
		{"an unconfirmed own name does not win", allowHost + denyHost,
			[]Candidate{cand("allowed.example", true, false), cand("bad.example", false, false)},
			true, rules.ActionDeny, "bad.example", false, false, []string{"allowed.example"}},
		{"a confirmed name of another program allows when nothing holds back", allowHost,
			[]Candidate{cand("other.example", true, false), cand("allowed.example", false, true)},
			true, rules.ActionAllow, "allowed.example", true, false, nil},
		{"names with no rule leave it to the mode", denyHost, []Candidate{cand("a.example", true, false)},
			false, 0, "a.example", false, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := Decide(matcher(t, tt.rules), rules.Query{}, conn(), tt.names)
			if o.Matched != tt.matched || o.Matched && o.Verdict != tt.verdict || o.Host != tt.host ||
				o.Confirmed != tt.confirmed || o.NotConfirmed != tt.waived || !slices.Equal(o.Lookups, tt.lookups) {
				t.Fatalf("outcome %+v", o)
			}
			if tt.waived && o.Waived.Rule.Host != "allowed.example" {
				t.Fatalf("waived %+v, want the allow rule by host", o.Waived)
			}
		})
	}
}

// A connection's Host is never read: only its names are.
func TestDecideIgnoresTheConnectionsHost(t *testing.T) {
	c := conn()
	c.Host = "allowed.example"
	if o := Decide(matcher(t, allowHost), rules.Query{}, c, nil); o.Matched {
		t.Fatalf("outcome %+v", o)
	}
}

// For any rules and any names, leaving a name unconfirmed never gives a
// looser verdict than confirming it: unconfirmed names only tighten.
func TestDecideUnconfirmedNeverLooser(t *testing.T) {
	ruleBodies := []string{allowHost, denyHost, askHost, denyAddr, allowAddr,
		"[[rule]]\nhost = \"*.example\"\naction = \"allow\"\n", "[[rule]]\nhost = \"shared.example\"\naction = \"deny\"\n"}
	hostsPool := []string{"allowed.example", "bad.example", "asked.example", "shared.example", "x.example"}
	strict := func(d rules.Decision) int { return strictness(d) }
	rnd := rand.New(rand.NewSource(4))
	for range 2000 {
		var src string
		for _, b := range ruleBodies {
			if rnd.Intn(2) == 0 {
				src += b
			}
		}
		m := matcher(t, src)
		var names []Candidate
		for i, h := range hostsPool {
			if rnd.Intn(2) == 0 {
				names = append(names, cand(h, i == 0 && rnd.Intn(2) == 0, true))
			}
		}
		all := Decide(m, rules.Query{}, conn(), names)
		for i := range names {
			less := slices.Clone(names)
			less[i].Confirmed = false
			got := Decide(m, rules.Query{}, conn(), less)
			// Looser: it allows where the confirmed run held back, or it
			// allows where the confirmed run left it to the mode.
			if got.Matched && got.Verdict == rules.ActionAllow && (strict(all.Decision) > 1 || !all.Matched) {
				t.Fatalf("rules %q names %+v: with %s unconfirmed %+v, confirmed %+v", src, names, names[i].Host, got.Decision, all.Decision)
			}
		}
	}
}

// When a name may be missing, the host is not known: a rule by host that
// holds back still matches and decides as deny, marked unknown; one that
// allows does not; a confirmed own name still decides alone.
func TestDecideNameUnknown(t *testing.T) {
	tests := []struct {
		name    string
		rules   string
		names   []Candidate
		matched bool
		unknown bool
		verdict rules.Action
	}{
		{"no name: a deny by host holds", denyHost, nil, true, true, rules.ActionDeny},
		{"no name: an ask by host denies", askHost, nil, true, true, rules.ActionDeny},
		{"no name: an allow by host does not match", allowHost, nil, false, false, 0},
		{"another name: a deny by host holds", denyHost, []Candidate{cand("a.example", true, false)}, true, true, rules.ActionDeny},
		{"an unconfirmed name: its allow gives way to the deny", allowHost + denyHost,
			[]Candidate{cand("allowed.example", true, false)}, true, true, rules.ActionDeny},
		{"a confirmed own name decides alone", allowHost + denyHost,
			[]Candidate{cand("allowed.example", true, true)}, true, false, rules.ActionAllow},
		{"an ip deny needs no name", denyAddr, nil, true, false, rules.ActionDeny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := Decide(matcher(t, tt.rules), rules.Query{}, partial(), tt.names)
			if o.Matched != tt.matched || o.Matched && (o.Verdict != tt.verdict || o.Unknown != tt.unknown) {
				t.Fatalf("outcome %+v", o.Decision)
			}
		})
	}
	// With the same rules and names whole, "no name" leaves it to the mode.
	if o := Decide(matcher(t, denyHost), rules.Query{}, conn(), nil); o.Matched {
		t.Fatalf("no name with whole names matched %+v", o.Decision)
	}
}

// For any rules and names, names that may be incomplete never give a
// looser verdict than the same names known to be whole.
func TestDecideNameUnknownNeverLooser(t *testing.T) {
	ruleBodies := []string{allowHost, denyHost, askHost, denyAddr, allowAddr,
		"[[rule]]\nhost = \"*.example\"\naction = \"allow\"\n", "[[rule]]\nport = 443\naction = \"ask\"\n"}
	hostsPool := []string{"allowed.example", "bad.example", "asked.example", "x.example"}
	rnd := rand.New(rand.NewSource(7))
	for range 2000 {
		var src string
		for _, b := range ruleBodies {
			if rnd.Intn(2) == 0 {
				src += b
			}
		}
		m := matcher(t, src)
		var names []Candidate
		for i, h := range hostsPool {
			if rnd.Intn(2) == 0 {
				names = append(names, cand(h, i == 0 && rnd.Intn(2) == 0, rnd.Intn(2) == 0))
			}
		}
		whole := Decide(m, rules.Query{}, conn(), names)
		part := Decide(m, rules.Query{}, partial(), names)
		if strictness(part.Decision) < strictness(whole.Decision) ||
			part.Matched && part.Verdict == rules.ActionAllow && !(whole.Matched && whole.Verdict == rules.ActionAllow) {
			t.Fatalf("rules %q names %+v: incomplete %+v, whole %+v", src, names, part.Decision, whole.Decision)
		}
	}
}
