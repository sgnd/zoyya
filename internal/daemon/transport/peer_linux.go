package transport

import "syscall"

// peerOfFD reads SO_PEERCRED: the account, group and process of the peer
// when it connected.
func peerOfFD(fd int) (Peer, error) {
	u, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return Peer{}, err
	}
	return Peer{UID: u.Uid, GID: u.Gid, PID: u.Pid}, nil
}
