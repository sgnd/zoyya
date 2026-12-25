package linux

import (
	"net/netip"
	"slices"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// decisionDeadline is how long a queued packet may wait for its decision
// (design, step 7). The join's time windows use it: an unconnected send
// counts only when it is at most this old, and a packet waits at most this
// long.
const decisionDeadline = 500 * time.Millisecond

// sendWait is how long the join waits for the reader to reach the record of
// an unconnected send whose socket it found. The hook wrote that record
// before the packet left, so only a reader that is behind makes it wait.
const sendWait = 50 * time.Millisecond

// joinWhy is how a join ended: with a program, or why it has none. The
// queue counts each; doctor shows the counts.
type joinWhy uint8

const (
	joinProven       joinWhy = iota // the socket and its owner are proven
	joinKernel                      // a UDP socket of the kernel no hook saw
	joinNotServed                   // ICMP: sock_diag serves no ping socket
	joinNoSocket                    // no socket has these ends: closed, or never made
	joinMany                        // more than one socket could have sent it
	joinNoRecord                    // the socket has no connect or send record
	joinNotCreated                  // the sensor did not see the socket made, and it is no MPTCP subflow
	joinOtherDest                   // the socket's last connect went elsewhere
	joinNoSend                      // no send to this destination within the deadline
	joinMPTCPOwner                  // the subflow's MPTCP socket has no owner on record
	joinKernelThread                // a kernel thread connected a kernel socket
	joinNoPacket                    // the packet's headers could not be read
	joinFailed                      // a lookup failed
	joinWhys
)

var joinWhyNames = [joinWhys]string{
	"proven", "kernel", "not served", "no socket", "many sockets", "no record", "not created",
	"other destination", "no send", "no MPTCP owner", "kernel thread", "unreadable packet", "lookup failed",
}

func (w joinWhy) String() string {
	if w < joinWhys {
		return joinWhyNames[w]
	}
	return "unknown"
}

// joinResult is the socket a queued packet joined to, and the event that
// names its program: the last connect, or the send. Only joinProven and
// joinKernel name a program; every other result leaves it unknown.
type joinResult struct {
	Why    joinWhy
	Cookie uint64
	Event  sensor.Event
}

// Known tells that the result names a program (which may still be unknown
// by its own Why, such as an exec since the connect).
func (r joinResult) Known() bool { return r.Why == joinProven || r.Why == joinKernel }

// snapshot is one run of the kernel's UDP socket iterator: when it
// started, its sockets, and the time of the last lost record read after it
// ended (ns since boot).
type snapshot struct {
	Start    uint64
	Sockets  sensor.KernelSockets
	LastLoss uint64
	Err      error
}

// joinSource is what the join reads: sock_diag, the sensor's socket map, its
// table of sends, and the kernel's UDP sockets.
type joinSource interface {
	// lookupTCP is the TCP socket with both ends of f; false when none.
	lookupTCP(f flow) (diagSock, bool, error)
	// dumpUDP lists the UDP sockets on f's local port, of every family
	// that can send f's packet.
	dumpUDP(f flow) ([]diagSock, error)
	socket(cookie uint64) (sensor.Socket, bool, error)
	sentSince(cookie uint64, dst netip.AddrPort, proto uint8, t uint64, wait time.Duration) (sensor.Event, bool)
	// kernelAfter is a run of the iterator that started at or after t.
	kernelAfter(t uint64) snapshot
	// connectSince is the record of the newest connect of cookie to dst
	// by proc made at or after t, with its names; it waits up to wait.
	connectSince(cookie uint64, dst netip.AddrPort, proto uint8, proc sensor.ProcessKey, t uint64, wait time.Duration) (sensor.Event, bool)
}

// joinFlow finds the socket that sent the packet of f, taken from the queue at
// the kernel time taken, and proves its owner (design, step 7, "The
// join"). Every doubt ends in a result without a program, never in another
// program's.
func joinFlow(src joinSource, f flow, taken uint64) joinResult {
	switch f.Proto {
	case protoTCP:
		s, ok, err := src.lookupTCP(f)
		if err != nil {
			return joinResult{Why: joinFailed}
		}
		if !ok {
			return joinResult{Why: joinNoSocket}
		}
		return connected(src, f, s.Cookie, taken)
	case protoUDP:
		return joinUDP(src, f, taken)
	}
	return joinResult{Why: joinNotServed}
}

// joinUDP takes the UDP socket that alone could have sent f: the one socket
// connected to f's destination, with no unconnected socket on the port
// that sent there within the deadline; or else the one socket on the port,
// unconnected, with a send there within the deadline.
func joinUDP(src joinSource, f flow, taken uint64) joinResult {
	all, err := src.dumpUDP(f)
	if err != nil {
		return joinResult{Why: joinFailed}
	}
	var cands, toDst []diagSock
	for _, s := range all {
		if s.Src.Port() != f.Src.Port() || !mayHaveSent(s.Src.Addr(), f.Src.Addr()) {
			continue
		}
		cands = append(cands, s)
		if s.State == tcpEstablished && sameAddr(s.Dst.Addr(), f.Dst.Addr()) && s.Dst.Port() == f.Dst.Port() {
			toDst = append(toDst, s)
		}
	}
	since := sub(taken, uint64(decisionDeadline))
	switch {
	case len(cands) == 0:
		return joinResult{Why: joinNoSocket}
	case len(toDst) > 1:
		return joinResult{Why: joinMany}
	case len(toDst) == 1:
		// An unconnected sibling on the port that sent to the same place may
		// be the sender: then the packet is not the connected socket's alone.
		for _, s := range cands {
			if s.State != tcpEstablished {
				if _, ok := src.sentSince(s.Cookie, f.Dst, f.Proto, since, 0); ok {
					return joinResult{Why: joinMany}
				}
			}
		}
		return connected(src, f, toDst[0].Cookie, taken)
	case len(cands) > 1:
		return joinResult{Why: joinMany}
	}
	s := cands[0]
	if s.State == tcpEstablished { // connected, to another destination
		return joinResult{Why: joinOtherDest, Cookie: s.Cookie}
	}
	if ev, ok := src.sentSince(s.Cookie, f.Dst, f.Proto, since, sendWait); ok {
		return joinResult{Why: joinProven, Cookie: s.Cookie, Event: ev}
	}
	return kernelOr(src, s.Cookie, taken, joinNoSend)
}

// connected proves the owner of a connected socket from its last connect:
// it must be to f's destination, on a socket the sensor saw made (or an
// MPTCP subflow, which takes the owner of its MPTCP socket), and not a
// kernel thread's connect on a kernel socket. The exec check is the
// socket map's (socketOf). The names come from the record of that connect
// (withNames).
func connected(src joinSource, f flow, cookie uint64, taken uint64) joinResult {
	s, ok, err := src.socket(cookie)
	if err != nil {
		return joinResult{Why: joinFailed, Cookie: cookie}
	}
	if !ok || !s.Connected {
		return joinResult{Why: joinNoRecord, Cookie: cookie}
	}
	last := s.Last
	if !sameAddr(last.IP, f.Dst.Addr()) || last.Port != f.Dst.Port() || last.Protocol != f.Proto {
		return joinResult{Why: joinOtherDest, Cookie: cookie}
	}
	if last.MPTCP {
		if last.Netns != s.Netns {
			return joinResult{Why: joinMPTCPOwner, Cookie: cookie}
		}
		owner, ok, err := src.socket(last.MPTCPCookie)
		switch {
		case err != nil:
			return joinResult{Why: joinFailed, Cookie: cookie}
		case last.MPTCPCookie == 0 || !ok || !owner.Connected:
			return joinResult{Why: joinMPTCPOwner, Cookie: cookie}
		}
		ev := owner.Last
		ev.Cookie, ev.MPTCP, ev.MPTCPCookie = cookie, true, last.MPTCPCookie
		ev.IP, ev.Port, ev.Protocol = last.IP, last.Port, last.Protocol
		return joinResult{Why: joinProven, Cookie: cookie, Event: ev}
	}
	if !s.Created {
		return joinResult{Why: joinNotCreated, Cookie: cookie}
	}
	if last.KernelThread && last.KernelSocket {
		// No program of an account; the event goes on, so the connection
		// builder can name a mounted file server's reconnect "kernel".
		return joinResult{Why: joinKernelThread, Cookie: cookie, Event: last}
	}
	return joinResult{Why: joinProven, Cookie: cookie, Event: withNames(src, f, cookie, s, taken)}
}

// withNames is the last connect of s with the host names its record had,
// when the reader read that record: the same process, to f's destination,
// at the time of the socket's last connect, and no older than the
// deadline. Else its names are not known (NamesWhole false): a connect the
// reader kept no record of, or one so old that its names may have changed.
// It waits for a record the reader may not have reached only for a recent
// connect.
func withNames(src joinSource, f flow, cookie uint64, s sensor.Socket, taken uint64) sensor.Event {
	ev := s.Last
	ev.Names, ev.NamesWhole = nil, false
	since := sub(taken, uint64(decisionDeadline))
	if s.LastTime < since {
		return ev
	}
	if rec, ok := src.connectSince(cookie, f.Dst, f.Proto, ev.Process, s.LastTime, sendWait); ok {
		ev.Names, ev.NamesWhole = rec.Names, rec.NamesWhole
	}
	return ev
}

// kernelOr names the socket the kernel's own when a run of the iterator
// that started after the packet was taken lists it, no hook could fail to
// mark a socket, and no record was lost from the earliest time the send can
// have been (taken minus the deadline) to the end of the run. Else the
// result is why.
func kernelOr(src joinSource, cookie uint64, taken uint64, why joinWhy) joinResult {
	if _, ok, err := src.socket(cookie); err != nil || ok {
		// A socket the sensor holds is no socket no hook saw.
		return joinResult{Why: why, Cookie: cookie}
	}
	snap := src.kernelAfter(taken)
	if snap.Err != nil || snap.Start < taken || snap.Sockets.Full {
		return joinResult{Why: why, Cookie: cookie}
	}
	if snap.LastLoss != 0 && snap.LastLoss >= sub(taken, uint64(decisionDeadline)) {
		return joinResult{Why: why, Cookie: cookie}
	}
	if !slices.Contains(snap.Sockets.Cookies, cookie) {
		return joinResult{Why: why, Cookie: cookie}
	}
	return joinResult{Why: joinKernel, Cookie: cookie, Event: sensor.Event{Cookie: cookie, Protocol: protoUDP, KernelSocket: true}}
}

// sub is a-b, or 0 when b is larger.
func sub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}
