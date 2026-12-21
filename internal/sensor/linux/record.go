package linux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/sgnd/zoyya/internal/sensor"
)

// connEvent mirrors struct conn_event of bpf/connect.c, field by field; a
// test compares the two through the object's BTF.
type connEvent struct {
	StartBoottime uint64
	CgroupID      uint64
	Cookie        uint64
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
	Pad           uint32
}

// recordSize is the size of one record on the ring.
const recordSize = 96

// The address families of the record.
const (
	afInet  = 2
	afInet6 = 10
)

// record is one decoded connect: the facts for the proof of the program,
// and the event without its program yet.
type record struct {
	kernel sensor.Kernel
	event  sensor.Event
}

// decodeRecord reads one record of the ring. The kernel wrote it, so a
// fault here is a mismatch of this build and its object, not an attack.
func decodeRecord(raw []byte) (record, error) {
	if len(raw) < recordSize {
		return record{}, fmt.Errorf("a record of %d bytes, want %d", len(raw), recordSize)
	}
	var e connEvent
	if err := binary.Read(bytes.NewReader(raw[:recordSize]), binary.LittleEndian, &e); err != nil {
		return record{}, err
	}
	var ip netip.Addr
	switch e.Family {
	case afInet:
		ip = netip.AddrFrom4([4]byte(e.Addr[:4]))
	case afInet6:
		ip = netip.AddrFrom16(e.Addr)
	default:
		return record{}, fmt.Errorf("a record of address family %d", e.Family)
	}
	process := sensor.ProcessKey{PID: e.Tgid, Start: e.StartBoottime}
	comm, _, _ := bytes.Cut(e.Comm[:], []byte{0})
	return record{
		kernel: sensor.Kernel{Process: process, ExeDev: e.ExeDev, ExeIno: e.ExeIno},
		event: sensor.Event{Process: process, UID: e.UID, GID: e.GID, Comm: string(comm),
			CgroupID: e.CgroupID, Cookie: e.Cookie, IP: ip, Port: binary.BigEndian.Uint16(e.Port[:2]),
			Protocol: uint8(e.Protocol)},
	}, nil
}
