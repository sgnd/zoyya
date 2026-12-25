package linux

import (
	"errors"
	"fmt"
	"os/user"
	"runtime"
	"strconv"

	"github.com/cilium/ebpf"

	"golang.org/x/sys/unix"
)

// hostNetns is the cookie of the host network namespace, the one of pid 1,
// whose sockets alone give host names. zoyyad must live in it: a cookie it
// read in a namespace of its own would make answers to that namespace's
// sockets count, and those of the host's not.
//
// A network namespace belongs to a thread, not to the process: setns moves
// one thread, and /proc/self names the process's first thread, which some
// other part of the program may have moved (Go never ends its first thread,
// so a goroutine that joins another namespace there and ends leaves it in
// that namespace). So the check and the socket that gives the cookie run on
// one locked thread, and the check reads that thread's own namespace.
func hostNetns() (uint64, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var self, init unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &self); err != nil {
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

// readDNSAccounts reads what each account of accounts put on the DNS ring
// and lost, and the one slot of other.
func readDNSAccounts(accounts, other *ebpf.Map) (map[uint32]dnsAccount, dnsAccount, error) {
	out := make(map[uint32]dnsAccount)
	var (
		uid uint32
		a   dnsAccount
	)
	it := accounts.Iterate()
	for it.Next(&uid, &a) && len(out) <= maxDNSAccounts {
		out[uid] = a
	}
	if err := it.Err(); err != nil {
		return nil, dnsAccount{}, fmt.Errorf("reading the DNS accounts: %w", err)
	}
	var o dnsAccount
	if err := other.Lookup(uint32(0), &o); err != nil {
		return nil, dnsAccount{}, fmt.Errorf("reading the other DNS accounts: %w", err)
	}
	return out, o, nil
}

// resolverAccounts are the accounts a local resolver runs as.
var resolverAccounts = []string{"systemd-resolve", "unbound", "dnsmasq", "named", "bind"}

// bigDNSAccounts are root and the accounts of local resolvers that exist
// here: they send DNS for every account.
func bigDNSAccounts() []uint32 {
	out := []uint32{0}
	for _, name := range resolverAccounts {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			out = append(out, uint32(id))
		}
	}
	return out
}

// resolverUIDs are the accounts of the local resolvers that exist here.
// Root is not one: it runs too much else.
func resolverUIDs() []uint32 {
	var out []uint32
	for _, name := range resolverAccounts {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil && id != 0 {
			out = append(out, uint32(id))
		}
	}
	return out
}
