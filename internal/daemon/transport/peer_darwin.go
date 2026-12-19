package transport

import (
	"errors"
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

// xucredVersion is XUCRED_VERSION of sys/ucred.h; x/sys has no constant for it.
const xucredVersion = 0

// peerOfFD reads LOCAL_PEERCRED and LOCAL_PEERPID: the account, the primary
// group and the process of the peer.
func peerOfFD(fd int) (Peer, error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Peer{}, fmt.Errorf("LOCAL_PEERCRED: %w", err)
	}
	if x.Version != xucredVersion {
		return Peer{}, errors.New("LOCAL_PEERCRED: unknown xucred version")
	}
	p := Peer{UID: x.Uid}
	if x.Ngroups > 0 {
		p.GID = x.Groups[0]
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return Peer{}, fmt.Errorf("LOCAL_PEERPID: %w", err)
	}
	if pid < 0 || pid > math.MaxInt32 {
		return Peer{}, fmt.Errorf("LOCAL_PEERPID: pid %d out of range", pid)
	}
	p.PID = int32(pid)
	return p, nil
}
