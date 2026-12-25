package linux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The kernel's own sockets, in bpf/sensor.c. The connect and send programs
// mark each socket the kernel made for itself that they see, in socket-local
// storage (kernel_marks), which lives and dies with the socket; a socket
// they cannot mark goes into the unmarked hash, and when that is full,
// unmarked_full is set. The UDP socket iterator lists the kernel's UDP
// sockets of a network namespace with those facts.
const (
	kernelMarksName  = "kernel_marks"
	unmarkedName     = "unmarked"
	unmarkedFullName = "unmarked_full"
	unmarkedSize     = 4096
	// kernelUDPProgram is the iterator. zoyyad loads it on its own, after
	// the other programs, and only where the connect and send programs can
	// mark: without marks, no socket may count as the kernel's own.
	kernelUDPProgram = "zoyya_kernel_udp"
)

// kernelUDP mirrors struct kernel_udp: one UDP socket the kernel made for
// itself, as the iterator writes it.
type kernelUDP struct {
	Cookie uint64
	Flags  uint32
	Encap  uint8 // udp_sock.encap_type
	Pad    [3]byte
}

// The flags of a kernelUDP.
const (
	kudpMarked   = 1 << 0 // a connect or send program saw it
	kudpUnmarked = 1 << 1 // a program saw it and could not mark it
)

const kernelUDPSize = 16

// udpEncapRxRPC is the encapsulation type rxrpc gives its UDP socket, at
// bind, before any send: until then no hook has seen it, and it looks like
// a tunnel's socket. rxrpc lets any program make the kernel send for it,
// so its sockets never count as the kernel's own.
const udpEncapRxRPC = 6

// decodeKernelUDP reads what one run of the iterator wrote. The kernel
// wrote it, so a fault here is a mismatch of this build and its object.
func decodeKernelUDP(raw []byte) ([]kernelUDP, error) {
	if len(raw)%kernelUDPSize != 0 {
		return nil, fmt.Errorf("an iterator output of %d bytes, not a multiple of %d", len(raw), kernelUDPSize)
	}
	socks := make([]kernelUDP, len(raw)/kernelUDPSize)
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, socks); err != nil {
		return nil, err
	}
	for _, k := range socks {
		if k.Flags&^(kudpMarked|kudpUnmarked) != 0 {
			return nil, fmt.Errorf("a kernel socket with flags %#x", k.Flags)
		}
	}
	return socks, nil
}

// kernelSockets reads one run of the iterator: the sockets no hook saw,
// except rxrpc's. full is whether unmarked had no room for a socket a hook
// saw.
func kernelSockets(raw []byte, full bool) (sensor.KernelSockets, error) {
	socks, err := decodeKernelUDP(raw)
	if err != nil {
		return sensor.KernelSockets{}, err
	}
	ks := sensor.KernelSockets{Full: full}
	for _, k := range socks {
		if k.Flags == 0 && k.Encap != udpEncapRxRPC {
			ks.Cookies = append(ks.Cookies, k.Cookie)
		}
	}
	return ks, nil
}

// withoutMarks makes the connect and send programs of spec load on a kernel
// whose cgroup sock_addr programs lack bpf_sk_storage_get: each call of it
// becomes r0 = 0, the answer of a mark that could not be made. Each socket
// of the kernel they see then goes into the unmarked hash; the iterator is
// not loaded there, so no socket counts as the kernel's own.
func withoutMarks(spec *ebpf.CollectionSpec) {
	for _, p := range spec.Programs {
		if p.Type != ebpf.CGroupSockAddr {
			continue
		}
		for i, ins := range p.Instructions {
			if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnSkStorageGet) {
				p.Instructions[i] = asm.Mov.Imm(asm.R0, 0).WithMetadata(ins.Metadata)
			}
		}
	}
}

// errNoMarks: the kernel cannot mark its sockets for the sensor.
var errNoMarks = errors.New("program type cgroup_sock_addr lacks helper bpf_sk_storage_get")

// probeMarks tells whether the connect and send programs can mark the
// kernel's sockets: nil when they can. The sensor runs without the marks;
// it then counts no socket as the kernel's own.
func probeMarks(k kernelFeatures) error {
	err := k.Helper(ebpf.CGroupSockAddr, asm.FnSkStorageGet)
	switch {
	case errors.Is(err, ebpf.ErrNotSupported):
		return errNoMarks
	case err != nil:
		return fmt.Errorf("the probe for bpf_sk_storage_get in cgroup_sock_addr failed: %v", err)
	}
	return nil
}

// kernelSocketsCheck is the doctor line of the kernel's own sockets: marks
// is why the connect and send programs cannot mark (nil: they can), iter
// why the iterator did not load (nil: it did). Without either, a tunnel's
// flows will show as an unknown program.
func kernelSocketsCheck(marks, iter error) sensor.Check {
	const (
		name = "kernel sockets"
		fix  = "use a kernel whose cgroup_sock_addr programs have bpf_sk_storage_get and whose UDP iterator " +
			"programs load, as the kernels Zoyya is tested on (5.15 to 6.18) do"
		without = ": no UDP socket counts as the kernel's own, so the flows of a tunnel such as WireGuard will show as an unknown program"
	)
	switch {
	case marks != nil:
		return sensor.Check{Name: name, Message: "the sensor cannot mark the kernel's sockets (" + marks.Error() + ")" + without, Fix: fix}
	case iter != nil:
		return sensor.Check{Name: name, Message: "the kernel's UDP socket iterator does not load (" + iter.Error() + ")" + without, Fix: fix}
	}
	return sensor.Check{Name: name, Status: sensor.OK,
		Message: "the sensor marks each socket of the kernel a hook sees, and lists the kernel's UDP sockets no hook saw"}
}
