package daemon

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// fakeFacts answers from fixed values.
type fakeFacts struct {
	locality rules.Locality
	servers  []netip.Addr
	hostNS   uint64
}

func (f fakeFacts) Locality(netip.Addr) rules.Locality { return f.locality }

func (fakeFacts) Resolver(netip.Addr) bool { return false }

func (f fakeFacts) FileServer(netns uint64, ip netip.Addr) bool {
	return netns == f.hostNS && slices.Contains(f.servers, ip)
}

const buildHostNS = 4096

var nfsServer = netip.MustParseAddr("192.0.2.20")

func userEvent() sensor.Event {
	return sensor.Event{Program: sensor.Program{Path: "/usr/bin/curl", Hash: "ab"}, ParentsKnown: true,
		Parents: []sensor.Parent{{Program: sensor.Program{Path: "/usr/bin/bash", Hash: "cd"}}, {Program: sensor.Program{}}},
		IP:      netip.MustParseAddr("::ffff:192.0.2.10"), Port: 443, Protocol: rules.ProtocolTCP, Netns: buildHostNS}
}

// kernelEvent is a kernel thread's TCP connect on a kernel socket to the
// mounted file server.
func kernelEvent() sensor.Event {
	return sensor.Event{KernelThread: true, KernelSocket: true, IP: nfsServer, Port: 2049, Protocol: rules.ProtocolTCP,
		Netns: buildHostNS}
}

// Every Linux program and parent is known to have no identifier and no
// valid signature; the path, the hash and the chain come from the event.
func TestBuildLinuxPrograms(t *testing.T) {
	c := build(userEvent(), nil)
	for i, p := range append([]rules.Program{c.Program}, c.Parents...) {
		if !p.NoID || p.ID != "" || p.Signature != rules.SignatureNone || p.NoPath {
			t.Errorf("program %d = %+v, want NoID and SignatureNone", i, p)
		}
	}
	if c.Program.Path != "/usr/bin/curl" || c.Program.Hash != "ab" || len(c.Parents) != 2 ||
		c.Parents[0].Path != "/usr/bin/bash" || c.Parents[1].Path != "" || !c.ParentsKnown {
		t.Fatalf("connection %+v", c)
	}
	if c.IP != netip.MustParseAddr("192.0.2.10") || c.Direction != rules.DirectionOut || c.Port != 443 ||
		c.Account != rules.AccountUnknown {
		t.Fatalf("connection %+v", c)
	}
}

// A rule by identifier or by signature matches no Linux program, whatever
// its action: the facts are known, not gaps.
func TestBuildNoIDRulesMatchNothing(t *testing.T) {
	for _, body := range []string{`program = "com.example.app"`, `signed = true`} {
		for _, action := range []string{"allow", "deny", "ask"} {
			set, err := rules.Parse([]byte("[[rule]]\n" + body + "\naction = \"" + action + "\"\n"))
			if err != nil {
				t.Fatal(err)
			}
			m, err := rules.NewMatcher(set)
			if err != nil {
				t.Fatal(err)
			}
			if d := m.Match(rules.Query{Now: time.Now()}, build(userEvent(), nil)); d.Matched {
				t.Errorf("%s %s matched: %+v", body, action, d)
			}
		}
	}
}

// The locality comes from the platform; without it, it is not known.
func TestBuildLocality(t *testing.T) {
	for _, l := range []rules.Locality{rules.LocalityLocal, rules.LocalityRemote, rules.LocalityUnknown} {
		if got := build(userEvent(), fakeFacts{locality: l}).Locality; got != l {
			t.Errorf("locality %v, want %v", got, l)
		}
	}
	if got := build(userEvent(), nil).Locality; got != rules.LocalityUnknown {
		t.Errorf("no facts: locality %v", got)
	}
}

// The host is absent only when the event's names are all of them; else it
// is not known.
func TestBuildHostUnknown(t *testing.T) {
	cases := []struct {
		name   string
		whole  bool
		names  []sensor.Name
		noHost bool
	}{
		{"names off or a record lost, no name", false, nil, false},
		{"names off or a record lost, with a name", false, []sensor.Name{{Host: "a.example"}}, false},
		{"whole, no name", true, nil, true},
		{"whole, with a name", true, []sensor.Name{{Host: "a.example"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := userEvent()
			ev.NamesWhole, ev.Names = tc.whole, tc.names
			c := build(ev, nil)
			if c.NoHost != tc.noHost || c.Host != "" {
				t.Fatalf("Host %q NoHost %v, want NoHost %v", c.Host, c.NoHost, tc.noHost)
			}
		})
	}
}

// A kernel thread's TCP connect on a kernel socket to a file server the
// host mounted is the program "kernel"; drop any one condition and it is
// not.
func TestBuildKernelProgram(t *testing.T) {
	facts := fakeFacts{servers: []netip.Addr{nfsServer}, hostNS: buildHostNS}
	c := build(kernelEvent(), facts)
	if c.Program.ID != "kernel" || !c.Program.NoPath || c.Program.Path != "" || !slices.Equal(c.Program.Groups, []string{"system"}) ||
		c.Program.Signature != rules.SignatureNone || c.Account != rules.AccountSystem || !c.ParentsKnown || len(c.Parents) != 0 {
		t.Fatalf("connection %+v", c)
	}
	not := []struct {
		name  string
		ev    func(*sensor.Event)
		facts Facts
	}{
		{"a user task", func(e *sensor.Event) { e.KernelThread = false }, facts},
		{"a socket of a program", func(e *sensor.Event) { e.KernelSocket = false }, facts},
		{"an MPTCP subflow", func(e *sensor.Event) { e.MPTCP = true }, facts},
		{"a UDP send", func(e *sensor.Event) { e.Protocol, e.Send = rules.ProtocolUDP, true }, facts},
		{"UDP", func(e *sensor.Event) { e.Protocol = rules.ProtocolUDP }, facts},
		{"the RDS port", func(e *sensor.Event) { e.Port = rdsTCPPort }, facts},
		{"another address", func(e *sensor.Event) { e.IP = netip.MustParseAddr("192.0.2.21") }, facts},
		{"another network namespace", func(e *sensor.Event) { e.Netns = buildHostNS + 1 }, facts},
		{"no facts", nil, nil},
	}
	for _, tc := range not {
		t.Run(tc.name, func(t *testing.T) {
			ev := kernelEvent()
			if tc.ev != nil {
				tc.ev(&ev)
			}
			c := build(ev, tc.facts)
			if c.Program.ID != "" || c.Program.NoPath || !c.Program.NoID || c.Account == rules.AccountSystem {
				t.Fatalf("connection %+v, want an unknown program", c)
			}
		})
	}
}
