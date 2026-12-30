// Package wayin tells how the session of a caller reaches this machine: from
// a console or a terminal of this machine, over SSH on the network, or over
// SSH through a tunnel this machine keeps by outgoing connections of its own
// (a WireGuard interface, a tun device a program holds such as Tailscale's,
// or a program that relays the session to sshd over loopback, such as
// cloudflared or a reverse SSH). A strict mode judges only new outgoing
// connections, so it leaves a session over the network alone, and it can cut
// the next connection such a tunnel makes to come back after a break.
//
// The session is read from SSH_CONNECTION in the environment of the nearest
// process above the caller that has it. That is the caller's own word: the
// look is a safety net for the person who sets a strict mode, not a check
// against them. The reads of the system are behind System; the reads of
// Linux are in system_linux.go. No other platform code.
package wayin

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/caller"
)

// Kind says how a session reaches this machine.
type Kind string

const (
	// Local: no process above the caller came in over SSH, or it came over
	// loopback from a program with no outgoing connections of its own.
	Local Kind = "local"
	// Network: over SSH on an interface that no tunnel of this machine holds.
	Network Kind = "network"
	// Tunnel: over SSH through a tunnel this machine keeps by its own
	// outgoing connections.
	Tunnel Kind = "tunnel"
	// Unknown: the look did not finish; Way.Why says what it could not read.
	Unknown Kind = "unknown"
)

// Via is the kind of tunnel a session comes in over.
type Via string

const (
	// WireGuard is a WireGuard interface of the kernel: no program holds it.
	WireGuard Via = "wireguard"
	// Tun is a tun device a program holds: Tailscale, wireguard-go, OpenVPN.
	Tun Via = "tun"
	// Relay is a program of this machine that carries the session to sshd
	// over loopback: cloudflared, a reverse SSH.
	Relay Via = "relay"
)

// The protocols of a flow.
const (
	TCP uint8 = 6
	UDP uint8 = 17
)

// Flow is the far end of one outgoing connection: address, port, protocol.
type Flow struct {
	Addr     netip.AddrPort
	Protocol uint8
}

// String is the flow as address:port/protocol.
func (f Flow) String() string {
	p := "udp"
	if f.Protocol == TCP {
		p = "tcp"
	}
	return f.Addr.String() + "/" + p
}

// Way is how one session reaches this machine.
type Way struct {
	Kind Kind
	// Local and Peer are this machine's end and the far end of the
	// session's connection, as SSH_CONNECTION names them.
	Local, Peer netip.AddrPort
	// Interface holds Local; "" for a session over loopback.
	Interface string
	// Via is the kind of tunnel, for Tunnel.
	Via Via
	// Program is the full path of the program that keeps the tunnel: ""
	// for the kernel's WireGuard, and when it could not be read.
	Program string
	// Peers are where the tunnel's own outgoing connections go, at most
	// maxFlows, each once.
	Peers []Flow
	// Unread: the tunnel has connections, or a program, the look could not
	// read: a UDP socket that sends without a fixed peer, endpoints that
	// did not read, no program found holding the device in this network
	// namespace, or a read that stopped at its bound (Peers then hold only
	// part of them).
	Unread bool
	// Why says what the look could not read, for Unknown.
	Why string
}

// System is what the look reads of this machine. Proc gives the processes
// above the caller with their environment.
type System interface {
	caller.ProcTable
	// Interface names the interface that holds addr, and the kind of tunnel
	// it is: "" for none. ErrNotFound when no interface holds addr.
	Interface(addr netip.Addr) (name string, via Via, err error)
	// TunHolder is the process that holds the tun device name in this
	// machine's network namespace, the one whose flows the rules judge.
	TunHolder(name string) (pid int, err error)
	// SocketOwner is the process that holds the TCP socket whose local end
	// is addr.
	SocketOwner(addr netip.AddrPort) (pid int, err error)
	// Program is the full path of the program process pid runs.
	Program(pid int) (string, error)
	// Flows are the far ends of the outgoing connections of process pid
	// that leave this machine; unread says it also holds a UDP socket with
	// no fixed peer, or a read stopped at its bound.
	Flows(pid int) (flows []Flow, unread bool, err error)
	// WireGuardPeers are the endpoints of the WireGuard interface name. With
	// an error, those it gives are only part of them.
	WireGuardPeers(name string) ([]netip.AddrPort, error)
}

// ErrNotFound: nothing on this machine is what the look asked for.
var ErrNotFound = errors.New("not found")

// sessionVar is the variable sshd sets in a session: "peer-address
// peer-port local-address local-port".
const sessionVar = "SSH_CONNECTION"

// maxWalk bounds the walk up the process tree.
const maxWalk = 64

// maxFlows bounds the peers a way names.
const maxFlows = 64

// Look is Find on sys, for one process id at a time.
func Look(sys System) func(ctx context.Context, pid int32) Way {
	return func(ctx context.Context, pid int32) Way { return Find(ctx, sys, pid) }
}

// ended is the why of a look whose request ended before it finished.
const ended = "the request ended before the look finished"

// Find is how the session of process pid reaches this machine. Once ctx
// ends, it starts no further read and the way is unknown.
func Find(ctx context.Context, sys System, pid int32) Way {
	if sys == nil {
		return Way{Kind: Unknown, Why: "this system has no look at sessions"}
	}
	if ctx.Err() != nil {
		return Way{Kind: Unknown, Why: ended}
	}
	text, found, why := session(sys, int(pid))
	switch {
	case why != "":
		return Way{Kind: Unknown, Why: why}
	case !found:
		return Way{Kind: Local}
	case ctx.Err() != nil:
		return Way{Kind: Unknown, Why: ended}
	}
	peer, local, ok := ParseSession(text)
	if !ok {
		return Way{Kind: Unknown, Why: "the session's " + sessionVar + " does not read as two addresses with their ports"}
	}
	w := Way{Kind: Network, Local: local, Peer: peer}
	if local.Addr().IsLoopback() || peer.Addr().IsLoopback() {
		return relay(ctx, sys, w)
	}
	name, via, err := sys.Interface(local.Addr())
	if err != nil {
		w.Kind, w.Why = Unknown, "no interface of this machine could be read to hold the session's address"
		return w
	}
	w.Interface = name
	if via != "" && ctx.Err() != nil {
		w.Kind, w.Via, w.Unread = Tunnel, via, true
		return w
	}
	switch via {
	case WireGuard:
		w.Kind, w.Via = Tunnel, WireGuard
		eps, err := sys.WireGuardPeers(name)
		var flows []Flow
		for _, ep := range eps {
			flows = append(flows, Flow{Addr: ep, Protocol: UDP})
		}
		var cut bool
		w.Peers, cut = distinct(flows)
		w.Unread = err != nil || cut || len(w.Peers) == 0
	case Tun:
		w.Kind, w.Via = Tunnel, Tun
		holder, err := sys.TunHolder(name)
		if err != nil {
			w.Unread = true
			return w
		}
		return withFlows(ctx, sys, w, holder)
	}
	return w
}

// relay is a session whose connection to sshd runs over loopback: a program
// of this machine carries it. When that program has outgoing connections of
// its own it is the tunnel; one with none, such as ssh to localhost at a
// terminal, makes a local session.
func relay(ctx context.Context, sys System, w Way) Way {
	if ctx.Err() != nil {
		w.Kind, w.Why = Unknown, ended
		return w
	}
	owner, err := sys.SocketOwner(w.Peer)
	if err != nil {
		w.Kind, w.Why = Unknown, "the program at the other end of the session's loopback connection could not be found"
		return w
	}
	w.Via = Relay
	t := withFlows(ctx, sys, w, owner)
	if t.Program != "" && len(t.Peers) == 0 && !t.Unread {
		return Way{Kind: Local, Local: w.Local, Peer: w.Peer}
	}
	return t
}

// withFlows makes w a tunnel kept by process pid: its program and where its
// outgoing connections go.
func withFlows(ctx context.Context, sys System, w Way, pid int) Way {
	w.Kind = Tunnel
	prog, err := sys.Program(pid)
	if err != nil || !strings.HasPrefix(prog, "/") {
		w.Unread = true
		return w
	}
	w.Program = prog
	if ctx.Err() != nil {
		w.Unread = true
		return w
	}
	flows, unread, err := sys.Flows(pid)
	var cut bool
	w.Peers, cut = distinct(flows)
	w.Unread = unread || cut || err != nil
	return w
}

// distinct keeps the first of each flow, at most maxFlows; cut says there
// were more.
func distinct(flows []Flow) (out []Flow, cut bool) {
	seen := map[Flow]bool{}
	for _, f := range flows {
		if seen[f] {
			continue
		}
		if len(out) == maxFlows {
			return out, true
		}
		seen[f] = true
		out = append(out, f)
	}
	return out, false
}

// session is the SSH_CONNECTION of the nearest process above pid, pid
// included, that has one. why says what stopped the walk before it found
// one or reached the first process of the system. A caller under sudo has
// lost the variable; the shell above it still has it.
func session(t caller.ProcTable, pid int) (text string, found bool, why string) {
	seen := map[int]bool{}
	for read := 0; ; read++ {
		switch {
		case pid == 1:
			return "", false, ""
		case read == maxWalk || pid < 1 || seen[pid]:
			return "", false, "the processes above the caller could not be followed to the first one"
		}
		seen[pid] = true
		p, ok := t.Proc(pid)
		if !ok {
			return "", false, "a process above the caller could not be read"
		}
		if p.Env == nil {
			return "", false, "the environment of a process above the caller could not be read"
		}
		if v, ok := p.Env(sessionVar); ok && v != "" {
			return v, true, ""
		}
		pid = p.PPID
	}
}

// maxSession bounds the text of SSH_CONNECTION that is read.
const maxSession = 256

// ParseSession reads SSH_CONNECTION: the peer's address and port, then
// this machine's. Zones are dropped and IPv4 in IPv6 is unmapped.
func ParseSession(s string) (peer, local netip.AddrPort, ok bool) {
	f := strings.Fields(s)
	if len(s) > maxSession || len(f) != 4 {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	pa, err1 := netip.ParseAddr(f[0])
	pp, err2 := strconv.ParseUint(f[1], 10, 16)
	la, err3 := netip.ParseAddr(f[2])
	lp, err4 := strconv.ParseUint(f[3], 10, 16)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(pa.WithZone("").Unmap(), uint16(pp)),
		netip.AddrPortFrom(la.WithZone("").Unmap(), uint16(lp)), true
}
