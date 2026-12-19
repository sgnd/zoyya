package transport

import "golang.org/x/sys/unix"

// peerOfFD reads SO_PEERCRED: the account, group and process of the peer
// when it connected.
func peerOfFD(fd int) (Peer, error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return Peer{}, err
	}
	return Peer{UID: u.Uid, GID: u.Gid, PID: u.Pid}, nil
}
