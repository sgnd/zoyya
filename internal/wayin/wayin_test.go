package wayin

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
)

// fakeSystem is a machine written down by hand: processes with their
// environment, interfaces, tun holders, sockets, programs and flows.
type fakeSystem struct {
	procs    map[int]caller.Proc
	ifaces   map[netip.Addr][2]string // address: interface name, via
	tuns     map[string]int           // tun device: holder
	owners   map[netip.AddrPort]int   // local end of a TCP socket: owner
	programs map[int]string
	flows    map[int][]Flow
	unread   map[int]bool
	wg       map[string][]netip.AddrPort
	wgCut    bool // wg gave only part of its endpoints
	flowsCut bool // the flows of a process read only in part
}

func (s fakeSystem) Proc(pid int) (caller.Proc, bool) {
	p, ok := s.procs[pid]
	return p, ok
}

func (s fakeSystem) Interface(addr netip.Addr) (string, Via, error) {
	v, ok := s.ifaces[addr]
	if !ok {
		return "", "", ErrNotFound
	}
	return v[0], Via(v[1]), nil
}

func (s fakeSystem) TunHolder(name string) (int, error) {
	if pid, ok := s.tuns[name]; ok {
		return pid, nil
	}
	return 0, ErrNotFound
}

func (s fakeSystem) SocketOwner(addr netip.AddrPort) (int, error) {
	if pid, ok := s.owners[addr]; ok {
		return pid, nil
	}
	return 0, ErrNotFound
}

func (s fakeSystem) Program(pid int) (string, error) {
	if p, ok := s.programs[pid]; ok {
		return p, nil
	}
	return "", errors.New("no such process")
}

func (s fakeSystem) Flows(pid int) ([]Flow, bool, error) {
	if s.flowsCut {
		return s.flows[pid], s.unread[pid], errors.New("cut")
	}
	return s.flows[pid], s.unread[pid], nil
}

func (s fakeSystem) WireGuardPeers(name string) ([]netip.AddrPort, error) {
	if eps, ok := s.wg[name]; ok {
		if s.wgCut {
			return eps, errors.New("cut")
		}
		return eps, nil
	}
	return nil, errors.New("wg is not installed")
}

func env(vars map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := vars[k]
		return v, ok
	}
}

// chain is the caller (pid 30) under sudo (pid 20), under a shell (pid 10)
// that carries conn as SSH_CONNECTION, under pid 1. sudo cleared the
// variable, as it does.
func chain(conn string) map[int]caller.Proc {
	shellEnv := map[string]string{"HOME": "/home/p"}
	if conn != "" {
		shellEnv[sessionVar] = conn
	}
	return map[int]caller.Proc{
		30: {PPID: 20, Name: "zoyya", Env: env(map[string]string{})},
		20: {PPID: 10, Name: "sudo", Env: env(map[string]string{})},
		10: {PPID: 1, Name: "bash", Env: env(shellEnv)},
	}
}

var (
	lanAddr  = netip.MustParseAddr("192.0.2.5")
	wgAddr   = netip.MustParseAddr("10.8.0.2")
	tsAddr   = netip.MustParseAddr("100.64.0.2")
	endpoint = netip.MustParseAddrPort("198.51.100.7:51820")
	derp     = Flow{Addr: netip.MustParseAddrPort("203.0.113.9:443"), Protocol: TCP}
)

func TestFindTellsHowTheSessionComesIn(t *testing.T) {
	sys := fakeSystem{
		ifaces: map[netip.Addr][2]string{
			lanAddr: {"eth0", ""}, wgAddr: {"wg0", string(WireGuard)}, tsAddr: {"tailscale0", string(Tun)},
		},
		tuns:     map[string]int{"tailscale0": 50},
		owners:   map[netip.AddrPort]int{netip.MustParseAddrPort("127.0.0.1:40000"): 60, netip.MustParseAddrPort("127.0.0.1:40100"): 70},
		programs: map[int]string{50: "/usr/sbin/tailscaled", 60: "/usr/bin/cloudflared", 70: "/usr/bin/ssh"},
		flows:    map[int][]Flow{50: {derp, derp}, 60: {derp}},
		unread:   map[int]bool{50: true},
		wg:       map[string][]netip.AddrPort{"wg0": {endpoint}},
	}
	for _, tt := range []struct {
		name, conn string
		want       Way
	}{
		{"a console", "", Way{Kind: Local}},
		{"ssh on the LAN", "192.0.2.9 50000 192.0.2.5 22",
			Way{Kind: Network, Peer: netip.MustParseAddrPort("192.0.2.9:50000"), Local: netip.MustParseAddrPort("192.0.2.5:22"), Interface: "eth0"}},
		{"ssh over the kernel's WireGuard", "10.8.0.1 50000 10.8.0.2 22",
			Way{Kind: Tunnel, Peer: netip.MustParseAddrPort("10.8.0.1:50000"), Local: netip.MustParseAddrPort("10.8.0.2:22"),
				Interface: "wg0", Via: WireGuard, Peers: []Flow{{Addr: endpoint, Protocol: UDP}}}},
		{"ssh over Tailscale's tun device", "100.64.0.1 50000 100.64.0.2 22",
			Way{Kind: Tunnel, Peer: netip.MustParseAddrPort("100.64.0.1:50000"), Local: netip.MustParseAddrPort("100.64.0.2:22"),
				Interface: "tailscale0", Via: Tun, Program: "/usr/sbin/tailscaled", Peers: []Flow{derp}, Unread: true}},
		{"ssh relayed by cloudflared", "127.0.0.1 40000 127.0.0.1 22",
			Way{Kind: Tunnel, Peer: netip.MustParseAddrPort("127.0.0.1:40000"), Local: netip.MustParseAddrPort("127.0.0.1:22"),
				Via: Relay, Program: "/usr/bin/cloudflared", Peers: []Flow{derp}}},
		{"ssh to localhost at a terminal", "127.0.0.1 40100 127.0.0.1 22",
			Way{Kind: Local, Peer: netip.MustParseAddrPort("127.0.0.1:40100"), Local: netip.MustParseAddrPort("127.0.0.1:22")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sys.procs = chain(tt.conn)
			got := Find(context.Background(), sys, 30)
			if got.Kind != tt.want.Kind || got.Local != tt.want.Local || got.Peer != tt.want.Peer || got.Interface != tt.want.Interface ||
				got.Via != tt.want.Via || got.Program != tt.want.Program || !slices.Equal(got.Peers, tt.want.Peers) || got.Unread != tt.want.Unread {
				t.Errorf("Find = %+v\nwant   %+v", got, tt.want)
			}
		})
	}
}

// What the look cannot read makes the way unknown, with the reason, or a
// tunnel whose peers are unread: never a session that rides nothing.
func TestFindSaysWhatItCouldNotRead(t *testing.T) {
	sys := fakeSystem{ifaces: map[netip.Addr][2]string{wgAddr: {"wg0", string(WireGuard)}, tsAddr: {"tailscale0", string(Tun)}}}
	for _, tt := range []struct {
		name  string
		procs map[int]caller.Proc
		kind  Kind
	}{
		{"a process above it is gone", map[int]caller.Proc{30: {PPID: 20, Env: env(nil)}}, Unknown},
		{"an environment that cannot be read", map[int]caller.Proc{30: {PPID: 1}}, Unknown},
		{"a loop", map[int]caller.Proc{30: {PPID: 31, Env: env(nil)}, 31: {PPID: 30, Env: env(nil)}}, Unknown},
		{"a value that does not parse", chain("10.8.0.1 x 10.8.0.2 22"), Unknown},
		{"an address no interface holds", chain("192.0.2.9 50000 192.0.2.77 22"), Unknown},
		{"a relay nobody holds", chain("127.0.0.1 40000 127.0.0.1 22"), Unknown},
		{"WireGuard without wg", chain("10.8.0.1 50000 10.8.0.2 22"), Tunnel},
		{"a tun device nobody is seen holding", chain("100.64.0.1 50000 100.64.0.2 22"), Tunnel},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sys.procs = tt.procs
			got := Find(context.Background(), sys, 30)
			if got.Kind != tt.kind {
				t.Fatalf("Find = %+v, want kind %s", got, tt.kind)
			}
			if got.Kind == Unknown && got.Why == "" {
				t.Errorf("an unknown way says no reason: %+v", got)
			}
			if got.Kind == Tunnel && (!got.Unread || len(got.Peers) != 0) {
				t.Errorf("a tunnel read without its peers is not marked unread: %+v", got)
			}
		})
	}
	if got := Find(context.Background(), nil, 30); got.Kind != Unknown || got.Why == "" {
		t.Errorf("no system: %+v", got)
	}
}

// A read that stopped at a bound leaves the tunnel unread, with the peers
// it read: more distinct flows than maxFlows, endpoints wg gave only in
// part. A request that ended starts no read.
func TestFindMarksACutReadUnread(t *testing.T) {
	var many []Flow
	for i := range maxFlows + 1 {
		many = append(many, Flow{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 443), Protocol: TCP})
	}
	sys := fakeSystem{
		ifaces:   map[netip.Addr][2]string{wgAddr: {"wg0", string(WireGuard)}, tsAddr: {"tailscale0", string(Tun)}},
		tuns:     map[string]int{"tailscale0": 50},
		programs: map[int]string{50: "/usr/sbin/tailscaled"},
		flows:    map[int][]Flow{50: many},
		wg:       map[string][]netip.AddrPort{"wg0": {endpoint}},
		wgCut:    true,
	}
	sys.procs = chain("100.64.0.1 50000 100.64.0.2 22")
	if got := Find(context.Background(), sys, 30); !got.Unread || len(got.Peers) != maxFlows || got.Program == "" {
		t.Errorf("past maxFlows: unread %v, %d peers, program %q; want unread, %d peers", got.Unread, len(got.Peers), got.Program, maxFlows)
	}
	sys.flows = map[int][]Flow{50: many[:maxFlows]}
	if got := Find(context.Background(), sys, 30); got.Unread {
		t.Errorf("exactly maxFlows flows are read whole: %+v", got)
	}
	sys.procs = chain("10.8.0.1 50000 10.8.0.2 22")
	if got := Find(context.Background(), sys, 30); !got.Unread || len(got.Peers) != 1 {
		t.Errorf("endpoints read in part: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Find(ctx, sys, 30); got.Kind != Unknown || got.Why != ended {
		t.Errorf("an ended request: %+v", got)
	}
}

// Each part of a tunnel that did not read whole, or that names no peer,
// marks it unread: endpoints, flows, and the program that holds it.
func TestFindMarksEachPartItCouldNotReadUnread(t *testing.T) {
	var endpoints []netip.AddrPort
	for i := range maxFlows + 1 {
		endpoints = append(endpoints, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 51820))
	}
	const (
		overWG    = "10.8.0.1 50000 10.8.0.2 22"
		overTun   = "100.64.0.1 50000 100.64.0.2 22"
		overRelay = "127.0.0.1 40000 127.0.0.1 22"
	)
	base := fakeSystem{
		ifaces: map[netip.Addr][2]string{wgAddr: {"wg0", string(WireGuard)}, tsAddr: {"tailscale0", string(Tun)}},
		tuns:   map[string]int{"tailscale0": 50},
		owners: map[netip.AddrPort]int{netip.MustParseAddrPort("127.0.0.1:40000"): 60},
		flows:  map[int][]Flow{50: {derp}},
		unread: map[int]bool{60: true},
	}
	for _, tt := range []struct {
		name, conn string
		change     func(*fakeSystem)
		program    string
		peers      int
	}{
		{"an interface with no endpoint", overWG, func(s *fakeSystem) { s.wg = map[string][]netip.AddrPort{"wg0": nil} }, "", 0},
		{"more endpoints than maxFlows", overWG, func(s *fakeSystem) { s.wg = map[string][]netip.AddrPort{"wg0": endpoints} }, "", maxFlows},
		{"flows read in part", overTun, func(s *fakeSystem) {
			s.programs, s.flowsCut = map[int]string{50: "/usr/sbin/tailscaled"}, true
		}, "/usr/sbin/tailscaled", 1},
		{"a holder whose program does not read", overTun, func(*fakeSystem) {}, "", 0},
		{"a program without a full path", overTun, func(s *fakeSystem) { s.programs = map[int]string{50: "tailscaled"} }, "", 0},
		{"a relay that sends with no fixed peer", overRelay, func(s *fakeSystem) {
			s.programs = map[int]string{60: "/usr/bin/cloudflared"}
		}, "/usr/bin/cloudflared", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sys := base
			sys.procs = chain(tt.conn)
			tt.change(&sys)
			got := Find(context.Background(), sys, 30)
			if got.Kind != Tunnel || !got.Unread || got.Program != tt.program || len(got.Peers) != tt.peers {
				t.Errorf("Find = %+v; want an unread tunnel of %q with %d peers", got, tt.program, tt.peers)
			}
		})
	}
}

// One loopback end is enough to make the session a relayed one.
func TestFindTakesEitherLoopbackEndForARelay(t *testing.T) {
	sys := fakeSystem{
		ifaces: map[netip.Addr][2]string{lanAddr: {"eth0", ""}},
		owners: map[netip.AddrPort]int{
			netip.MustParseAddrPort("127.0.0.1:40000"): 60, netip.MustParseAddrPort("192.0.2.9:40000"): 60},
		programs: map[int]string{60: "/usr/bin/cloudflared"},
		flows:    map[int][]Flow{60: {derp}},
	}
	for _, conn := range []string{"127.0.0.1 40000 192.0.2.5 22", "192.0.2.9 40000 127.0.0.1 22"} {
		sys.procs = chain(conn)
		if got := Find(context.Background(), sys, 30); got.Kind != Tunnel || got.Via != Relay {
			t.Errorf("%s: Find = %+v; want a relay", conn, got)
		}
	}
}

func TestParseSession(t *testing.T) {
	for _, tt := range []struct {
		in          string
		peer, local string
		ok          bool
	}{
		{"192.0.2.9 50000 192.0.2.5 22", "192.0.2.9:50000", "192.0.2.5:22", true},
		{"2001:db8::9 50000 2001:db8::5 22", "[2001:db8::9]:50000", "[2001:db8::5]:22", true},
		{"::ffff:192.0.2.9 50000 ::ffff:192.0.2.5 22", "192.0.2.9:50000", "192.0.2.5:22", true},
		{"fe80::9%eth0 50000 fe80::5%eth0 22", "[fe80::9]:50000", "[fe80::5]:22", true},
		{"192.0.2.9 50000 192.0.2.5", "", "", false},
		{"192.0.2.9 70000 192.0.2.5 22", "", "", false},
		{"host 50000 192.0.2.5 22", "", "", false},
	} {
		peer, local, ok := ParseSession(tt.in)
		if ok != tt.ok || (ok && (peer.String() != tt.peer || local.String() != tt.local)) {
			t.Errorf("ParseSession(%q) = %v %v %v; want %s %s %v", tt.in, peer, local, ok, tt.peer, tt.local, tt.ok)
		}
	}
}
