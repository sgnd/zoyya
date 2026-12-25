package linux

import (
	"encoding/binary"
	"fmt"

	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The resolver program sees each send on a unix stream from or to a
// process of a local resolver's account, as systemd-resolved answers
// nss-resolve over varlink. It puts the send on the DNS ring, charged to
// the account of the program at the other end.
const (
	resolverProgram = "zoyya_resolver"
	// resolverUIDsMap holds the accounts of the local resolvers, and
	// resolverStreams the streams a program sent a request on.
	resolverUIDsMap = "resolver_uids"
	resolverStreams = "resolver_streams"
	// resolverHook is the kernel function the program runs on.
	resolverHook = "unix_stream_sendmsg"
)

// maxResolverUIDs is how many accounts resolverUIDsMap holds.
const maxResolverUIDs = 16

// resolverData is the most bytes of one send a record holds.
const resolverData = 2048

// resolverEvent mirrors struct resolver_event of bpf/sensor.c; a test
// compares the two through the object's BTF.
type resolverEvent struct {
	Stream      uint64 // the connection, the same for a request and its reply
	ClientStart uint64 // request: the program's start, ns since boot
	ClientTgid  uint32 // request: the program
	UID         uint32 // the program's account: the owner of its subuid range
	Len         uint32 // bytes of the send in Data
	WireLen     uint32 // bytes of the send
	Dir         uint8  // resolverRequest or resolverReply
	Pad         [7]uint8
	Data        [resolverData]byte
}

// resolverRecordSize is the size of one resolver record on the DNS ring;
// it differs from dnsRecordSize, which is how the reader tells them apart.
const resolverRecordSize = 2088

// The directions of a resolver record.
const (
	resolverRequest = 1 // the program's send to the resolver
	resolverReply   = 2 // the resolver's send to the program
)

// decodeResolver reads one resolver record of the DNS ring. The kernel
// wrote it, so a fault in it is a mismatch of this build and its object.
// The send it gives holds a part of raw.
func decodeResolver(raw []byte) (names.Varlink, error) {
	if len(raw) != resolverRecordSize {
		return names.Varlink{}, fmt.Errorf("a resolver record of %d bytes, want %d", len(raw), resolverRecordSize)
	}
	le := binary.LittleEndian
	n, wire, dir := le.Uint32(raw[24:]), le.Uint32(raw[28:]), raw[32]
	if dir != resolverRequest && dir != resolverReply || n == 0 || n > resolverData || wire < n {
		return names.Varlink{}, fmt.Errorf("a resolver record of direction %d, %d of %d bytes", dir, n, wire)
	}
	v := names.Varlink{Request: dir == resolverRequest, Stream: le.Uint64(raw[0:]), UID: le.Uint32(raw[20:]),
		Data: raw[40 : 40+n], Cut: wire > n}
	if start := le.Uint64(raw[8:]); v.Request && start != 0 {
		v.Client = sensor.ProcessKey{PID: le.Uint32(raw[16:]), Start: start}
	}
	return v, nil
}

// resolverCheck is the doctor line of the names a local resolver gives a
// program: from its replies over varlink (nss-resolve), each the asking
// program's own, unless the resolver program does not run. Lookups over
// D-Bus (org.freedesktop.resolve1) and through nscd are not traced: their
// names stay names of others, and their losses are not charged to the
// program that asked.
func resolverCheck(off error) sensor.Check {
	const name = "names from the local resolver"
	const untraced = "lookups over D-Bus (org.freedesktop.resolve1) and through nscd are not traced"
	if off != nil {
		return sensor.Check{Name: name, Message: "a name systemd-resolved gives a program over varlink is a name of others: " + off.Error() + "; " + untraced,
			Fix: "run zoyyad on a kernel whose fentry programs load (BTF, as the kernels zoyya is tested on, 5.15 to 6.18, have)"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: "a name systemd-resolved gives a program over varlink is the program's own, " +
		"and a reply that is lost or cut marks only that program's account; " + untraced}
}
