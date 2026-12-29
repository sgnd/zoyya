package linux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// connEvent mirrors struct conn_event of bpf/sensor.c, field by field; a
// test compares the two through the object's BTF.
type connEvent struct {
	StartBoottime uint64
	CgroupID      uint64
	Cookie        uint64
	Netns         uint64 // the cookie of the socket's network namespace
	Time          uint64 // of the connect or send, ns since boot
	ExeIno        uint64
	ExeDev        uint32
	Tgid          uint32
	Tid           uint32
	UID           uint32
	GID           uint32
	Port          [4]byte // network byte order in the first two bytes
	Addr          [16]byte
	Family        uint16
	Protocol      uint16
	Comm          [16]byte
	Flags         uint32
	Kind          uint32
	Pad           uint32
	MptcpCookie   uint64 // the cookie of the subflow's MPTCP socket
}

// procEvent mirrors struct proc_event of bpf/sensor.c.
type procEvent struct {
	Start       uint64
	ParentStart uint64
	ExeIno      uint64
	Time        uint64
	ExeDev      uint32
	Tgid        uint32
	ParentTgid  uint32
	Kind        uint32
	Comm        [16]byte
}

// The sizes of the two records on the ring, by which they are told apart.
const (
	recordSize     = 128
	procRecordSize = 64
)

// The flags of a connect record.
const (
	connNoExecRecord = 1 << 0
	connExeChanged   = 1 << 1
	connKernelSocket = 1 << 2 // the kernel made the socket for itself
	connKernelThread = 1 << 3 // a kernel thread ran the hook
	connMPTCP        = 1 << 4 // the socket is an MPTCP subflow
	connFlags        = connNoExecRecord | connExeChanged | connKernelSocket | connKernelThread | connMPTCP
)

// The kinds of a connect record.
const (
	connConnect = 1 // a connect()
	connSend    = 2 // a send with an address on a UDP socket that is not connected
)

// dnsPort is the port of a resolver.
const dnsPort = 53

// The kinds of a process record.
const (
	procExec = 1
	procFork = 2
)

// The address families of the record.
const (
	afInet  = 2
	afInet6 = 10
)

// record is one decoded connect or send: the facts for the proof of the
// program, the event without its program yet, and when it was made.
type record struct {
	kernel sensor.Kernel
	event  sensor.Event
	time   uint64 // ns since boot
}

// procRecord is one decoded exec or fork.
type procRecord struct {
	kind uint32
	// exec: the process, the file it now runs, its new name. fork: the new
	// process.
	kernel sensor.Kernel
	comm   string
	parent sensor.ProcessKey // fork: the process that forked
}

// decodeRecord reads one connect record of the ring. The kernel wrote it,
// so a fault here is a mismatch of this build and its object, not an
// attack.
func decodeRecord(raw []byte) (record, error) {
	if len(raw) != recordSize {
		return record{}, fmt.Errorf("a connect record of %d bytes, want %d", len(raw), recordSize)
	}
	var e connEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e); err != nil {
		return record{}, err
	}
	return decodeConn(e)
}

// decodeConn turns a connect record into the facts and the event.
func decodeConn(e connEvent) (record, error) {
	var ip netip.Addr
	switch e.Family {
	case afInet:
		ip = netip.AddrFrom4([4]byte(e.Addr[:4]))
	case afInet6:
		ip = netip.AddrFrom16(e.Addr)
	default:
		return record{}, fmt.Errorf("a record of address family %d", e.Family)
	}
	if e.Flags&^connFlags != 0 {
		return record{}, fmt.Errorf("a record with flags %#x", e.Flags)
	}
	if e.Kind != connConnect && e.Kind != connSend {
		return record{}, fmt.Errorf("a connect record of kind %d", e.Kind)
	}
	process := sensor.ProcessKey{PID: e.Tgid, Start: e.StartBoottime}
	return record{
		kernel: sensor.Kernel{Process: process, ExeDev: e.ExeDev, ExeIno: e.ExeIno,
			NoExecRecord: e.Flags&connNoExecRecord != 0, ExeChanged: e.Flags&connExeChanged != 0},
		event: sensor.Event{Process: process, UID: e.UID, GID: e.GID, Comm: cString(e.Comm[:]),
			CgroupID: e.CgroupID, Cookie: e.Cookie, Netns: e.Netns, IP: ip, Port: binary.BigEndian.Uint16(e.Port[:2]),
			Protocol: uint8(e.Protocol), Send: e.Kind == connSend,
			KernelSocket: e.Flags&connKernelSocket != 0, KernelThread: e.Flags&connKernelThread != 0,
			MPTCP: e.Flags&connMPTCP != 0, MPTCPCookie: e.MptcpCookie},
		time: e.Time,
	}, nil
}

// decodeProcRecord reads one process record of the ring.
func decodeProcRecord(raw []byte) (procRecord, error) {
	if len(raw) != procRecordSize {
		return procRecord{}, fmt.Errorf("a process record of %d bytes, want %d", len(raw), procRecordSize)
	}
	var e procEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e); err != nil {
		return procRecord{}, err
	}
	r := procRecord{kind: e.Kind, kernel: sensor.Kernel{Process: sensor.ProcessKey{PID: e.Tgid, Start: e.Start}}}
	switch e.Kind {
	case procExec:
		r.kernel.ExeDev, r.kernel.ExeIno, r.comm = e.ExeDev, e.ExeIno, cString(e.Comm[:])
	case procFork:
		r.parent = sensor.ProcessKey{PID: e.ParentTgid, Start: e.ParentStart}
	default:
		return procRecord{}, fmt.Errorf("a process record of kind %d", e.Kind)
	}
	return r, nil
}

// records turns the records of the ring into lineage entries and events.
// The sensor's reader owns it.
type records struct {
	host    sensor.Host
	lineage *sensor.Lineage
	sink    sensor.Sink
	// procLost reads how many process records the ring had no room for.
	procLost func() (uint64, error)
	lost     uint64 // that count when the lineage last forgot
	// dns reads the DNS ring into the names; nil: no names.
	dns *dnsReader
	// sends keeps each send with an address and each connect for the
	// queue: the join and the names of a flow; nil: none.
	sends *sends
	// owners keeps the owner of each socket's last connect or send, whom
	// its bytes count for; nil: none.
	owners *sockOwners
	// silent watches the sockets of UDP connects for the traffic loop to
	// name those that sent nothing; nil: byte counting is off.
	silent *silentWatch
}

// handle takes one record of the ring, seen at now. A process record goes
// into the lineage: an exec with its program proven at once, while the
// process still runs that file, a fork as who forked whom. A connect
// record goes to the sink as an event, with its program proven and its
// parents from the lineage. The ring keeps the order the kernel wrote the
// records in, so a process's fork and exec come before its connects.
//
// Before a connect takes its parents, the count of lost process records is
// read: when it grew, or cannot be read, the lineage forgets every program
// it holds, since any process may have run the exec whose record was lost. A program counts the loss in the same run
// in which its record found no room, so a process whose exec record was
// lost, and its children, connect only after the count grew.
//
// Before a connect takes its host names, the DNS ring is read: a program
// received its answer before it connected, so the answer is on that ring
// already. The names count as whole only when no DNS record of the
// connect's account was let go for as long as a name is kept
// (dnsReader.Whole).
func (r *records) handle(raw []byte, now time.Time) error {
	if len(raw) == procRecordSize {
		p, err := decodeProcRecord(raw)
		if err != nil {
			return err
		}
		if p.kind == procExec {
			r.lineage.Exec(p.kernel.Process, sensor.Identify(r.host, p.kernel), p.comm)
		} else {
			r.lineage.Fork(p.kernel.Process, p.parent)
		}
		return nil
	}
	c, err := decodeRecord(raw)
	if err != nil {
		return err
	}
	if n, err := r.procLost(); err != nil || n != r.lost {
		r.lineage.Forget()
		r.lost = n
	}
	ev := c.event
	ev.Seen = now
	ev.Program = sensor.Identify(r.host, c.kernel)
	ev.Parents, ev.ParentsKnown = r.lineage.Parents(ev.Process)
	if r.dns != nil {
		if err := r.dns.drain(now); err != nil {
			return err
		}
		if ev.Port == dnsPort {
			r.dns.tracker.Sent(ev.Cookie, ev.Process, now)
		}
		ev.Names = r.dns.tracker.Names(ev.Process, ev.IP, now)
		ev.NamesWhole = r.dns.Whole(ev.UID, now)
	}
	if r.sends != nil { // sends prove an unconnected flow; connects give a flow its names
		r.sends.add(ev, c.time)
	}
	if r.owners != nil {
		r.owners.put(ev.Cookie, owner{program: ev.Program, comm: ev.Comm, uid: ev.UID})
	}
	if r.silent != nil && ev.Protocol == 17 && !ev.Send && !ev.KernelSocket && !ev.KernelThread {
		r.silent.put(ev.Cookie, now)
	}
	r.sink.Observe(ev)
	return nil
}

// cString is the text of a NUL-terminated name.
func cString(b []byte) string {
	s, _, _ := bytes.Cut(b, []byte{0})
	return string(s)
}
