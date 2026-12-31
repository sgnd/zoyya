package daemon

import (
	"net/netip"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// Facts are what the platform tells of a connection besides its event.
// internal/sensor/linux fills it on Linux.
type Facts interface {
	// Locality tells whether ip is on a network the machine is attached
	// to; LocalityUnknown when it cannot tell.
	Locality(ip netip.Addr) rules.Locality
	// FileServer tells whether a connection in the network namespace with
	// cookie netns goes to the server of a network file system the host
	// has mounted.
	FileServer(netns uint64, ip netip.Addr) bool
	// Resolver tells whether ip is a resolver the machine is configured
	// to use, whose port 53 allow-dns lets through.
	Resolver(ip netip.Addr) bool
}

// rdsTCPPort is the port RDS over TCP always connects to. RDS lets any
// program make a kernel thread connect to an address it picks, so a
// connect to this port is never the kernel's own.
const rdsTCPPort = 16385

// kernelProgram is the program "kernel": the system itself, with no path.
func kernelProgram() rules.Program {
	return rules.Program{ID: "kernel", NoPath: true, Groups: []string{"system"}, Signature: rules.SignatureNone}
}

// build is the one place an event of the sensor becomes the connection the
// rule engine decides on. Linux knows no program identifier and reads no
// code signature, so every program and parent has NoID and SignatureNone:
// facts, not gaps. A kernel thread's TCP connect to a mounted file server
// of the host is the program "kernel". The host is left out (the names
// are matched one by one, names.Decide); NoHost tells whether the names
// of the event are all of them. f nil: no locality, no file server.
func build(ev sensor.Event, f Facts) rules.Connection {
	ip := ev.IP.WithZone("").Unmap()
	c := rules.Connection{Direction: rules.DirectionOut, IP: ip, Port: ev.Port, Protocol: ev.Protocol,
		NoHost: ev.NamesWhole}
	if f != nil {
		c.Locality = f.Locality(ip)
	}
	if ev.KernelThread && ev.KernelSocket && !ev.MPTCP && !ev.Send && ev.Protocol == rules.ProtocolTCP &&
		ev.Port != rdsTCPPort && f != nil && f.FileServer(ev.Netns, ip) {
		c.Program, c.Account, c.ParentsKnown = kernelProgram(), rules.AccountSystem, true
		c.UIDKnown = true // the system itself: user id 0
		return c
	}
	// A flow joined to no process carries user id 0, and a kernel thread's
	// stands for no program's account: neither is a fact.
	if ev.Process != (sensor.ProcessKey{}) && !ev.KernelThread {
		c.UID, c.Login, c.UIDKnown = ev.UID, ev.UID, true
	}
	c.Program = linuxProgram(ev.Program)
	c.ParentsKnown = ev.ParentsKnown
	for _, p := range ev.Parents {
		c.Parents = append(c.Parents, linuxProgram(p.Program))
	}
	return c
}

// linuxProgram is p as the rule engine reads it on Linux.
func linuxProgram(p sensor.Program) rules.Program {
	return rules.Program{Path: p.Path, Hash: p.Hash, NoID: true, Signature: rules.SignatureNone}
}
