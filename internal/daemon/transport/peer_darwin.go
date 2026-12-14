package transport

import (
	"errors"
	"fmt"
	"math"
	"syscall"
	"unsafe"
)

// The options of the local socket level, from the system header
// sys/un.h. The standard library's syscall package has no helper for them.
const (
	solLocal      = 0   // SOL_LOCAL
	localPeerCred = 0x1 // LOCAL_PEERCRED: struct xucred of the peer
	localPeerPID  = 0x2 // LOCAL_PEERPID: pid of the peer
	xucredVersion = 0   // XUCRED_VERSION
)

// xucred is struct xucred of sys/ucred.h.
type xucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	Groups  [16]uint32
}

// peerOfFD reads LOCAL_PEERCRED and LOCAL_PEERPID: the account, the primary
// group and the process of the peer.
func peerOfFD(fd int) (Peer, error) {
	var x xucred
	n := uint32(unsafe.Sizeof(x))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), solLocal, localPeerCred,
		uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 {
		return Peer{}, fmt.Errorf("LOCAL_PEERCRED: %w", errno)
	}
	if x.Version != xucredVersion || n < uint32(unsafe.Offsetof(x.Groups)) {
		return Peer{}, errors.New("LOCAL_PEERCRED: unknown xucred layout")
	}
	p := Peer{UID: x.UID}
	if x.NGroups > 0 {
		p.GID = x.Groups[0]
	}
	pid, err := syscall.GetsockoptInt(fd, solLocal, localPeerPID)
	if err != nil {
		return Peer{}, fmt.Errorf("LOCAL_PEERPID: %w", err)
	}
	if pid < 0 || pid > math.MaxInt32 {
		return Peer{}, fmt.Errorf("LOCAL_PEERPID: pid %d out of range", pid)
	}
	p.PID = int32(pid)
	return p, nil
}
