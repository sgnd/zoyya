package linux

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// hostNetns is the cookie of the host network namespace, the one of pid 1,
// whose sockets alone give host names. zoyyad must live in it: a cookie it
// read in a namespace of its own would make answers to that namespace's
// sockets count, and those of the host's not.
func hostNetns() (uint64, error) {
	var self, init unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &self); err != nil {
		return 0, fmt.Errorf("reading the network namespace of zoyyad: %w", err)
	}
	if err := unix.Stat("/proc/1/ns/net", &init); err != nil {
		return 0, fmt.Errorf("reading the network namespace of pid 1: %w", err)
	}
	if self.Dev != init.Dev || self.Ino != init.Ino {
		return 0, errors.New("zoyyad runs in a network namespace of its own, not the host's")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("opening a socket to read the network namespace's cookie: %w", err)
	}
	defer unix.Close(fd)
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return 0, fmt.Errorf("reading the network namespace's cookie (SO_NETNS_COOKIE, Linux 5.14): %w", err)
	}
	return cookie, nil
}
