package linux

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// fakeSource is the join's view of a kernel in a test.
type fakeSource struct {
	tcp     map[flow]diagSock
	udp     []diagSock
	sockets map[uint64]sensor.Socket
	sent    map[uint64]sentEvent // by cookie; the destination is checked
	snap    snapshot
	err     error
	// conns are the connect records with names, by cookie.
	conns map[uint64]sentEvent
}

func (f *fakeSource) lookupTCP(fl flow) (diagSock, bool, error) {
	s, ok := f.tcp[fl]
	return s, ok, f.err
}
func (f *fakeSource) dumpUDP(flow) ([]diagSock, error) { return f.udp, f.err }
func (f *fakeSource) socket(c uint64) (sensor.Socket, bool, error) {
	s, ok := f.sockets[c]
	return s, ok, nil
}
func (f *fakeSource) sentSince(c uint64, dst netip.AddrPort, proto uint8, t uint64, _ time.Duration) (sensor.Event, bool) {
	e, ok := f.sent[c]
	if !ok || e.time < t || !sameAddr(e.ev.IP, dst.Addr()) || e.ev.Port != dst.Port() || e.ev.Protocol != proto {
		return sensor.Event{}, false
	}
	return e.ev, true
}
func (f *fakeSource) kernelAfter(uint64) snapshot { return f.snap }
func (f *fakeSource) connectSince(c uint64, dst netip.AddrPort, proto uint8, proc sensor.ProcessKey, t uint64, _ time.Duration) (sensor.Event, bool) {
	e, ok := f.conns[c]
	if !ok || e.time < t || e.ev.Process != proc || !sameAddr(e.ev.IP, dst.Addr()) || e.ev.Port != dst.Port() || e.ev.Protocol != proto {
		return sensor.Event{}, false
	}
	return e.ev, true
}

var (
	local4 = netip.MustParseAddrPort("10.0.0.2:40000")
	dest4  = netip.MustParseAddrPort("192.0.2.1:443")
	local6 = netip.MustParseAddrPort("[2001:db8::2]:40000")
	dest6  = netip.MustParseAddrPort("[2001:db8::1]:53")
)

const now = uint64(100 * time.Second)

func proven() sensor.Program { return sensor.Program{Why: sensor.WhyProven, Path: "/usr/bin/x"} }

var errTest = errors.New("a lookup failed")

func connect(cookie uint64, dst netip.AddrPort, proto uint8) sensor.Event {
	return sensor.Event{Cookie: cookie, IP: dst.Addr(), Port: dst.Port(), Protocol: proto, Process: sensor.ProcessKey{PID: 7}, Program: proven()}
}

func TestJoinTCP(t *testing.T) {
	for _, tt := range []struct {
		name string
		src  netip.AddrPort
		dst  netip.AddrPort
		sock sensor.Socket
		has  bool
		want joinWhy
	}{
		{"v4 proven", local4, dest4, sensor.Socket{Created: true, Connected: true, Last: connect(1, dest4, protoTCP)}, true, joinProven},
		{"v6 proven", local6, dest6, sensor.Socket{Created: true, Connected: true, Last: connect(1, dest6, protoTCP)}, true, joinProven},
		{"no socket", local4, dest4, sensor.Socket{}, false, joinNoSocket},
		{"no record", local4, dest4, sensor.Socket{Created: true}, true, joinNoRecord},
		{"other destination", local4, dest4, sensor.Socket{Created: true, Connected: true, Last: connect(1, dest6, protoTCP)}, true, joinOtherDest},
		{"not created", local4, dest4, sensor.Socket{Connected: true, Last: connect(1, dest4, protoTCP)}, true, joinNotCreated},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := flow{Src: tt.src, Dst: tt.dst, Proto: protoTCP}
			src := &fakeSource{tcp: map[flow]diagSock{}, sockets: map[uint64]sensor.Socket{}}
			if tt.has {
				src.tcp[f] = diagSock{Cookie: 1, Src: tt.src, Dst: tt.dst, State: tcpEstablished}
				src.sockets[1] = tt.sock
			}
			got := joinFlow(src, f, now)
			if got.Why != tt.want {
				t.Fatalf("join %v, want %v", got.Why, tt.want)
			}
			if tt.want == joinProven && (got.Event.Process.PID != 7 || got.Cookie != 1) {
				t.Fatalf("event %+v", got.Event)
			}
		})
	}
}

// A kernel thread's connect on a kernel socket names no program here.
func TestJoinKernelThreadIsUnknown(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	ev := connect(1, dest4, protoTCP)
	ev.KernelThread, ev.KernelSocket = true, true
	src := &fakeSource{tcp: map[flow]diagSock{f: {Cookie: 1}}, sockets: map[uint64]sensor.Socket{1: {Created: true, Connected: true, Last: ev}}}
	if got := joinFlow(src, f, now); got.Why != joinKernelThread || got.Known() {
		t.Fatalf("join %v", got.Why)
	}
}

// An MPTCP subflow takes the owner of its MPTCP socket, never the task the
// subflow ran in, and is unknown when that socket has no owner on record
// or lives in another namespace.
func TestJoinMPTCPSubflow(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	sub := sensor.Event{Cookie: 2, IP: dest4.Addr(), Port: dest4.Port(), Protocol: protoTCP, MPTCP: true, MPTCPCookie: 9,
		Netns: 5, Process: sensor.ProcessKey{PID: 99}, KernelSocket: true}
	owner := connect(9, dest4, protoTCP)
	for _, tt := range []struct {
		name    string
		netns   uint64
		sockets map[uint64]sensor.Socket
		want    joinWhy
	}{
		{"owner", 5, map[uint64]sensor.Socket{9: {Created: true, Connected: true, Last: owner}}, joinProven},
		{"no owner", 5, nil, joinMPTCPOwner},
		{"other namespace", 6, map[uint64]sensor.Socket{9: {Created: true, Connected: true, Last: owner}}, joinMPTCPOwner},
	} {
		t.Run(tt.name, func(t *testing.T) {
			socks := map[uint64]sensor.Socket{2: {Netns: tt.netns, Connected: true, Last: sub}}
			for k, v := range tt.sockets {
				socks[k] = v
			}
			src := &fakeSource{tcp: map[flow]diagSock{f: {Cookie: 2}}, sockets: socks}
			got := joinFlow(src, f, now)
			if got.Why != tt.want {
				t.Fatalf("join %v, want %v", got.Why, tt.want)
			}
			if tt.want == joinProven && (got.Event.Process.PID != 7 || got.Event.Cookie != 2 || !got.Event.MPTCP) {
				t.Fatalf("event %+v, want the MPTCP socket's owner on the subflow", got.Event)
			}
		})
	}
}

// A proven connected flow takes the names of its connect's record: the
// same process, the same destination, and the socket's last connect,
// within the deadline. Without that record its names are not known
// (NamesWhole false), never "no name".
func TestJoinTakesTheNamesOfTheConnect(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	at := now - uint64(10*time.Millisecond)
	rec := connect(2, dest4, protoTCP)
	rec.Names, rec.NamesWhole = []sensor.Name{{Host: "a.example", Own: true}}, true
	other := rec
	other.Process.PID = 8
	for _, tt := range []struct {
		name     string
		lastTime uint64
		conns    map[uint64]sentEvent
		names    int
		whole    bool
	}{
		{"its record", at, map[uint64]sentEvent{2: {ev: rec, time: at}}, 1, true},
		{"no record", at, nil, 0, false},
		{"another process's record", at, map[uint64]sentEvent{2: {ev: other, time: at}}, 0, false},
		{"an older connect's record", at, map[uint64]sentEvent{2: {ev: rec, time: at - 1}}, 0, false},
		{"a connect past the deadline", now - uint64(2*decisionDeadline), map[uint64]sentEvent{2: {ev: rec, time: now - uint64(2*decisionDeadline)}}, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			last := connect(2, dest4, protoTCP)
			last.NamesWhole = true // the kernel's record carries no names: must not count
			src := &fakeSource{tcp: map[flow]diagSock{f: {Cookie: 2}}, conns: tt.conns,
				sockets: map[uint64]sensor.Socket{2: {Created: true, Connected: true, Last: last, LastTime: tt.lastTime}}}
			got := joinFlow(src, f, now)
			if got.Why != joinProven {
				t.Fatalf("join %v", got.Why)
			}
			if len(got.Event.Names) != tt.names || got.Event.NamesWhole != tt.whole {
				t.Fatalf("names %+v whole %v, want %d names, whole %v", got.Event.Names, got.Event.NamesWhole, tt.names, tt.whole)
			}
		})
	}
}

func udpSock(cookie uint64, src string, dst string) diagSock {
	s := diagSock{Cookie: cookie, Src: netip.MustParseAddrPort(src)}
	if dst != "" {
		s.Dst, s.State = netip.MustParseAddrPort(dst), tcpEstablished
	} else {
		s.Dst = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		s.State = 7 // TCP_CLOSE: unconnected
	}
	return s
}

func sentTo(cookie uint64, dst netip.AddrPort, at uint64) sentEvent {
	return sentEvent{ev: connect(cookie, dst, protoUDP), time: at}
}

func TestJoinUDP(t *testing.T) {
	recent := now - uint64(100*time.Millisecond)
	old := now - uint64(2*decisionDeadline)
	f4 := flow{Src: local4, Dst: dest4, Proto: protoUDP}
	f6 := flow{Src: local6, Dst: dest6, Proto: protoUDP}
	connectedSock := map[uint64]sensor.Socket{1: {Created: true, Connected: true, Last: connect(1, dest4, protoUDP)}}
	for _, tt := range []struct {
		name    string
		f       flow
		udp     []diagSock
		sockets map[uint64]sensor.Socket
		sent    map[uint64]sentEvent
		want    joinWhy
	}{
		{"connected v4", f4, []diagSock{udpSock(1, "10.0.0.2:40000", "192.0.2.1:443")}, connectedSock, nil, joinProven},
		{"unconnected v6 send", f6, []diagSock{udpSock(1, "[2001:db8::2]:40000", "")},
			map[uint64]sensor.Socket{1: {Created: true}}, map[uint64]sentEvent{1: sentTo(1, dest6, recent)}, joinProven},
		{"wildcard send", f4, []diagSock{udpSock(1, "0.0.0.0:40000", "")},
			map[uint64]sensor.Socket{1: {Created: true}}, map[uint64]sentEvent{1: sentTo(1, dest4, recent)}, joinProven},
		{"send too old", f6, []diagSock{udpSock(1, "[2001:db8::2]:40000", "")},
			map[uint64]sensor.Socket{1: {Created: true}}, map[uint64]sentEvent{1: sentTo(1, dest6, old)}, joinNoSend},
		{"send elsewhere", f6, []diagSock{udpSock(1, "[2001:db8::2]:40000", "")},
			map[uint64]sensor.Socket{1: {Created: true}}, map[uint64]sentEvent{1: sentTo(1, dest4, recent)}, joinNoSend},
		{"reuseport group", f4, []diagSock{udpSock(1, "10.0.0.2:40000", ""), udpSock(2, "10.0.0.2:40000", "")},
			nil, map[uint64]sentEvent{1: sentTo(1, dest4, recent)}, joinMany},
		{"wildcard beside another's exact socket", f4, []diagSock{udpSock(1, "0.0.0.0:40000", ""), udpSock(2, "10.0.0.2:40000", "")},
			nil, map[uint64]sentEvent{1: sentTo(1, dest4, recent)}, joinMany},
		{"two connected to the destination", f4, []diagSock{udpSock(1, "10.0.0.2:40000", "192.0.2.1:443"), udpSock(2, "0.0.0.0:40000", "192.0.2.1:443")},
			connectedSock, nil, joinMany},
		{"connected beside an unconnected sender", f4, []diagSock{udpSock(1, "10.0.0.2:40000", "192.0.2.1:443"), udpSock(2, "0.0.0.0:40000", "")},
			connectedSock, map[uint64]sentEvent{2: sentTo(2, dest4, recent)}, joinMany},
		{"connected beside an idle unconnected one", f4, []diagSock{udpSock(1, "10.0.0.2:40000", "192.0.2.1:443"), udpSock(2, "0.0.0.0:40000", "")},
			connectedSock, nil, joinProven},
		{"other address on the port", f4, []diagSock{udpSock(2, "10.0.0.3:40000", "")}, nil, nil, joinNoSocket},
		{"v6 wildcard reaches v4", f4, []diagSock{udpSock(1, "[::]:40000", "")},
			map[uint64]sensor.Socket{1: {Created: true}}, map[uint64]sentEvent{1: sentTo(1, dest4, recent)}, joinProven},
		{"v4 wildcard does not reach v6", f6, []diagSock{udpSock(1, "0.0.0.0:40000", "")}, nil, nil, joinNoSocket},
		{"closed socket", f4, nil, nil, nil, joinNoSocket},
		{"connected elsewhere", f4, []diagSock{udpSock(1, "10.0.0.2:40000", "198.51.100.1:443")}, nil, nil, joinOtherDest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := &fakeSource{udp: tt.udp, sockets: tt.sockets, sent: tt.sent, snap: snapshot{Err: errTest}}
			got := joinFlow(src, tt.f, now)
			if got.Why != tt.want {
				t.Fatalf("join %v, want %v", got.Why, tt.want)
			}
		})
	}
}

// A ping socket has no sock_diag: its flow names no program.
func TestJoinICMPIsNotServed(t *testing.T) {
	for _, p := range []uint8{protoICMP, protoICMPv6} {
		if got := joinFlow(&fakeSource{}, flow{Proto: p}, now); got.Why != joinNotServed || got.Known() {
			t.Fatalf("protocol %d: join %v", p, got.Why)
		}
	}
}

// A lookup that fails never names a program.
func TestJoinFailedLookupIsUnknown(t *testing.T) {
	src := &fakeSource{err: errTest}
	for _, p := range []uint8{protoTCP, protoUDP} {
		if got := joinFlow(src, flow{Src: local4, Dst: dest4, Proto: p}, now); got.Why != joinFailed {
			t.Fatalf("protocol %d: join %v", p, got.Why)
		}
	}
}

// An unconnected UDP socket no hook saw is the kernel's only from a run of
// the iterator that started after the packet was taken, with no hook that
// failed to mark, and no lost record since the earliest time of the send.
func TestJoinKernelSocketNeedsAFreshCleanSnapshot(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoUDP}
	good := snapshot{Start: now, Sockets: sensor.KernelSockets{Cookies: []uint64{3}}}
	for _, tt := range []struct {
		name string
		snap snapshot
		held bool // the sensor holds the socket
		want joinWhy
	}{
		{"listed", good, false, joinKernel},
		{"held by the sensor", good, true, joinNoSend},
		{"run before the packet", snapshot{Start: now - 1, Sockets: good.Sockets}, false, joinNoSend},
		{"a hook could not mark", snapshot{Start: now, Sockets: sensor.KernelSockets{Cookies: []uint64{3}, Full: true}}, false, joinNoSend},
		{"loss in the window", snapshot{Start: now, Sockets: good.Sockets, LastLoss: now - uint64(decisionDeadline)}, false, joinNoSend},
		{"loss before the window", snapshot{Start: now, Sockets: good.Sockets, LastLoss: now - uint64(decisionDeadline) - 1}, false, joinKernel},
		{"not listed", snapshot{Start: now}, false, joinNoSend},
		{"no iterator", snapshot{Err: errTest}, false, joinNoSend},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := &fakeSource{udp: []diagSock{udpSock(3, "10.0.0.2:40000", "")}, sockets: map[uint64]sensor.Socket{}, snap: tt.snap}
			if tt.held {
				src.sockets[3] = sensor.Socket{Created: true}
			}
			if got := joinFlow(src, f, now); got.Why != tt.want {
				t.Fatalf("join %v, want %v", got.Why, tt.want)
			}
		})
	}
}

// Every cause has a name for doctor.
func TestEveryJoinCauseHasAName(t *testing.T) {
	for w := range joinWhys {
		if joinWhy(w).String() == "" || joinWhy(w).String() == "unknown" {
			t.Fatalf("cause %d has no name", w)
		}
	}
}

func TestParseFlow(t *testing.T) {
	v4 := make([]byte, 28)
	v4[0], v4[9] = 0x45, protoUDP
	copy(v4[12:], []byte{10, 0, 0, 2})
	copy(v4[16:], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(v4[20:], 40000)
	binary.BigEndian.PutUint16(v4[22:], 443)
	f, err := parseFlow(v4)
	if err != nil || f.Src != local4 || f.Dst != dest4 || f.Proto != protoUDP {
		t.Fatalf("v4: %+v, %v", f, err)
	}
	// IPv6 with a hop-by-hop header before TCP.
	v6 := make([]byte, 40+8+4)
	v6[0], v6[6] = 0x60, ip6HopByHop
	a, b := local6.Addr().As16(), dest6.Addr().As16()
	copy(v6[8:], a[:])
	copy(v6[24:], b[:])
	v6[40], v6[41] = protoTCP, 0
	binary.BigEndian.PutUint16(v6[48:], 40000)
	binary.BigEndian.PutUint16(v6[50:], 53)
	f, err = parseFlow(v6)
	if err != nil || f.Src != local6 || f.Dst != dest6 || f.Proto != protoTCP {
		t.Fatalf("v6: %+v, %v", f, err)
	}
	for name, p := range map[string][]byte{"empty": nil, "short v4": v4[:23], "short v6": v6[:44], "v5": {0x50}} {
		if _, err := parseFlow(p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	frag := append([]byte(nil), v4...)
	binary.BigEndian.PutUint16(frag[6:], 5)
	if _, err := parseFlow(frag); err == nil {
		t.Error("a later fragment parsed")
	}
}

// FuzzParseFlow: no packet panics the parser, and a parsed flow has ports
// only for TCP and UDP.
func FuzzParseFlow(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2})
	f.Fuzz(func(t *testing.T, p []byte) {
		fl, err := parseFlow(p)
		if err == nil && fl.Proto != protoTCP && fl.Proto != protoUDP && (fl.Src.Port() != 0 || fl.Dst.Port() != 0) {
			t.Fatalf("ports on protocol %d", fl.Proto)
		}
	})
}

func TestDiagMessages(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	req := diagRequest(afInetDiag, protoTCP, &f)
	if len(req) != inetDiagReqSize || req[0] != afInetDiag || req[1] != protoTCP ||
		binary.BigEndian.Uint16(req[8:]) != 40000 || binary.BigEndian.Uint16(req[10:]) != 443 ||
		netip.AddrFrom4([4]byte(req[12:16])) != local4.Addr() || netip.AddrFrom4([4]byte(req[28:32])) != dest4.Addr() {
		t.Fatalf("request % x", req)
	}
	// An answer for cookie 0x0000000500000007 on IPv6.
	msg := make([]byte, inetDiagMsgSize)
	msg[0], msg[1] = afInet6Diag, tcpEstablished
	binary.BigEndian.PutUint16(msg[4:], 40000)
	binary.BigEndian.PutUint16(msg[6:], 53)
	a, b := local6.Addr().As16(), dest6.Addr().As16()
	copy(msg[8:], a[:])
	copy(msg[24:], b[:])
	binary.NativeEndian.PutUint32(msg[44:], 7)
	binary.NativeEndian.PutUint32(msg[48:], 5)
	s, err := parseDiagMsg(msg)
	if err != nil || s.Cookie != 5<<32|7 || s.Src != local6 || s.Dst != dest6 || s.State != tcpEstablished {
		t.Fatalf("answer %+v, %v", s, err)
	}
	if _, err := parseDiagMsg(msg[:70]); err == nil {
		t.Fatal("a short answer parsed")
	}
}

// The bytecode keeps exactly the sockets on one local port: run here as the
// kernel's inet_diag_bc_run reads it.
func TestPortFilter(t *testing.T) {
	attr := portFilter(40000)
	if int(binary.NativeEndian.Uint16(attr)) != len(attr) || binary.NativeEndian.Uint16(attr[2:]) != inetDiagBytecode {
		t.Fatalf("attribute % x", attr)
	}
	prog := attr[4:]
	run := func(port uint16) bool {
		pc := 0
		for pc < len(prog) {
			code, yes, no := prog[pc], int(prog[pc+1]), int(binary.NativeEndian.Uint16(prog[pc+2:]))
			arg := binary.NativeEndian.Uint16(prog[pc+6:])
			ok := code == inetDiagBCSrcGE && port >= arg || code == inetDiagBCSrcLE && port <= arg
			if ok {
				pc += yes
			} else {
				pc += no
			}
		}
		return pc == len(prog)
	}
	for port, want := range map[uint16]bool{40000: true, 39999: false, 40001: false, 0: false} {
		if run(port) != want {
			t.Errorf("port %d: kept %v", port, !want)
		}
	}
}

func TestSendsSince(t *testing.T) {
	s := newSends(decisionDeadline)
	ev := connect(4, dest4, protoUDP)
	ev.Send = true
	s.add(ev, now)
	if _, ok := s.since(4, dest4, protoUDP, now, 0); !ok {
		t.Fatal("the send is not found")
	}
	if _, ok := s.since(4, dest4, protoUDP, now+1, 0); ok {
		t.Fatal("an older send counted")
	}
	if _, ok := s.since(4, dest6, protoUDP, 0, 0); ok {
		t.Fatal("a send to another place counted")
	}
	// A send that comes while the join waits.
	go func() {
		time.Sleep(10 * time.Millisecond)
		s.add(ev, now+5)
	}()
	if _, ok := s.since(4, dest4, protoUDP, now+5, time.Second); !ok {
		t.Fatal("the waiting join missed the send")
	}
}

// A connect is kept apart from a send: a connect record never proves a
// send, and a send never stands for a connect.
func TestConnectsAreKeptApartFromSends(t *testing.T) {
	s := newSends(decisionDeadline)
	c := connect(4, dest4, protoTCP)
	c.Names = []sensor.Name{{Host: "a.example"}}
	s.add(c, now)
	if _, ok := s.since(4, dest4, protoTCP, 0, 0); ok {
		t.Fatal("a connect counted as a send")
	}
	got, ok := s.connectSince(4, dest4, protoTCP, c.Process, now, 0)
	if !ok || len(got.Names) != 1 {
		t.Fatalf("the connect is not found: %+v %v", got, ok)
	}
	if _, ok := s.connectSince(4, dest4, protoTCP, sensor.ProcessKey{PID: 8}, now, 0); ok {
		t.Fatal("another process's connect counted")
	}
	if _, ok := s.connectSince(4, dest4, protoTCP, c.Process, now+1, 0); ok {
		t.Fatal("an older connect counted")
	}
	snd := connect(5, dest4, protoUDP)
	snd.Send = true
	s.add(snd, now)
	if _, ok := s.connectSince(5, dest4, protoUDP, snd.Process, 0, 0); ok {
		t.Fatal("a send counted as a connect")
	}
}

// One account fills at most its share of the table: past it its own new
// records are not kept, and another account's still are.
func TestOneAccountCannotFillTheTable(t *testing.T) {
	s := newSends(decisionDeadline)
	for i := range sendsPerAccount {
		ev := connect(uint64(i+1), dest4, protoTCP)
		ev.UID = 1000
		s.add(ev, now)
	}
	over := connect(uint64(sendsPerAccount+1), dest4, protoTCP)
	over.UID = 1000
	s.add(over, now)
	if _, ok := s.connectSince(over.Cookie, dest4, protoTCP, over.Process, 0, 0); ok {
		t.Fatal("the account kept more than its share")
	}
	other := connect(uint64(sendsPerAccount+2), dest4, protoTCP)
	other.UID = 1001
	s.add(other, now)
	if _, ok := s.connectSince(other.Cookie, dest4, protoTCP, other.Process, 0, 0); !ok {
		t.Fatal("another account's record was not kept")
	}
	// Once the old records end, the account has room again.
	later := connect(uint64(sendsPerAccount+3), dest4, protoTCP)
	later.UID = 1000
	s.add(later, now+uint64(decisionDeadline)+1)
	if _, ok := s.connectSince(later.Cookie, dest4, protoTCP, later.Process, 0, 0); !ok {
		t.Fatal("the account has no room after its records ended")
	}
}

// Each answer comes from a run that started at or after the asked time.
func TestSnapshotsStartAfterTheAsk(t *testing.T) {
	var clock uint64 = 10
	tick := func() uint64 { clock++; return clock }
	runs := 0
	s := &snapshots{run: func() snapshot { runs++; return snapshot{} }}
	got := s.after(5, tick)
	if got.Start < 5 || runs != 1 {
		t.Fatalf("snapshot %+v after %d runs", got, runs)
	}
}

// A run that panics still answers its caller with an error, and the next
// caller gets a fresh run.
func TestSnapshotsPanicFreesTheSlot(t *testing.T) {
	var clock uint64 = 10
	tick := func() uint64 { clock++; return clock }
	runs := 0
	s := &snapshots{run: func() snapshot {
		runs++
		if runs == 1 {
			panic("iterator")
		}
		return snapshot{}
	}}
	if got := s.after(5, tick); !errors.Is(got.Err, errSnapPanic) {
		t.Fatalf("after a panic: %+v", got)
	}
	if got := s.after(5, tick); got.Err != nil || runs != 2 {
		t.Fatalf("after the panic: %+v, %d runs", got, runs)
	}
}

// A run that blocks gives its callers a timeout within the wait; while it
// still blocks, a later caller does not wait again; once it ends, runs go on.
func TestSnapshotsBlockedRunTimesOut(t *testing.T) {
	var clock atomic.Uint64
	tick := func() uint64 { return clock.Add(1) }
	release := make(chan struct{})
	var runs atomic.Int32
	s := &snapshots{wait: 50 * time.Millisecond, run: func() snapshot {
		if runs.Add(1) == 1 {
			<-release
		}
		return snapshot{}
	}}
	begin := time.Now()
	if got := s.after(0, tick); !errors.Is(got.Err, errSnapTimeout) {
		t.Fatalf("blocked run: %+v", got)
	}
	if took := time.Since(begin); took > time.Second {
		t.Fatalf("the wait took %v", took)
	}
	begin = time.Now()
	if got := s.after(0, tick); !errors.Is(got.Err, errSnapTimeout) || time.Since(begin) > 20*time.Millisecond {
		t.Fatalf("second caller: %+v after %v", got, time.Since(begin))
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := s.after(0, tick)
		if got.Err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no run after the release: %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPercentile(t *testing.T) {
	var l []time.Duration
	for i := 1; i <= 100; i++ {
		l = append(l, time.Duration(i))
	}
	if p := percentile(l, 99); p != 99 {
		t.Fatalf("p99 %d", p)
	}
	if p := percentile(nil, 99); p != 0 {
		t.Fatalf("p99 of none %d", p)
	}
}

func TestOwnCgroupPath(t *testing.T) {
	p, level, err := ownCgroupPath([]byte("0::/system.slice/zoyyad.service\n"))
	if err != nil || p != "/system.slice/zoyyad.service" || level != 2 {
		t.Fatalf("%q %d %v", p, level, err)
	}
	if _, _, err := ownCgroupPath([]byte("0::/\n")); err != errRootCgroup {
		t.Fatalf("the root cgroup: %v", err)
	}
	if _, _, err := ownCgroupPath([]byte("1:name=systemd:/x\n")); err == nil {
		t.Fatal("no v2 line, no error")
	}
}

func TestQueueCheck(t *testing.T) {
	var s queueStats
	s.off = errQueueNotStarted
	if c := s.check(); c.Status != sensor.NotInstalled {
		t.Fatalf("%+v", c)
	}
	s.off = nil
	s.decided(joinResult{Why: joinProven}, sensor.Accept, time.Millisecond, false)
	s.decided(joinResult{Why: joinMany}, sensor.Accept, time.Millisecond, false)
	if c := s.check(); c.Status != sensor.OK || c.Name != queueCheckName {
		t.Fatalf("%+v", c)
	}
}
