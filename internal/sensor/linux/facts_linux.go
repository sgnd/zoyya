package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"golang.org/x/sys/unix"
)

// routeTimeout bounds one route lookup.
const routeTimeout = 500 * time.Millisecond

// Facts are what the host tells of a connection besides its event: where
// its address is, and which addresses serve a mounted network file system.
// Safe for use by several goroutines at once.
type Facts struct {
	servers   fileServers
	resolvers resolverSet
	once      sync.Once
	host      uint64 // the cookie of the host network namespace; 0: not known
	seq       atomic.Uint32
}

// NewFacts reads the host as it is when asked.
func NewFacts() *Facts {
	return &Facts{servers: fileServers{read: readMountTable, now: time.Now},
		resolvers: resolverSet{read: func() []netip.Addr { return readResolvers(resolverFiles) }, now: time.Now}}
}

// Resolver tells whether ip is a resolver the machine is configured to
// use, as the files name them, read again at most every resolversEvery.
func (f *Facts) Resolver(ip netip.Addr) bool { return f.resolvers.Has(ip) }

func readMountTable() ([]byte, error) { return os.ReadFile(mountTable) }

// FileServer tells whether a connection in the network namespace with
// cookie netns goes to the server of a network file system mounted in the
// host's mount namespace. Only the host's network namespace counts: a
// mount table holds no namespace of its addresses.
func (f *Facts) FileServer(netns uint64, ip netip.Addr) bool {
	f.once.Do(func() { f.host, _ = hostNetns() })
	if f.host == 0 || netns != f.host {
		return false
	}
	return f.servers.Has(ip)
}

// Locality tells whether ip is on a network the host is attached to, by a
// route lookup in zoyyad's network namespace, the host's: local for an
// address of the host or one on a link, with no gateway; remote for one
// through a gateway. A lookup that fails, a route with several next hops,
// or a route of another kind (unreachable, prohibited, blackhole), leaves
// it unknown.
func (f *Facts) Locality(ip netip.Addr) rules.Locality {
	if !ip.IsValid() {
		return rules.LocalityUnknown
	}
	l, err := f.route(ip.WithZone("").Unmap())
	if err != nil {
		return rules.LocalityUnknown
	}
	return l
}

// route asks the kernel for the route to ip with RTM_GETROUTE.
func (f *Facts) route(ip netip.Addr) (rules.Locality, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return rules.LocalityUnknown, err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(routeTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return rules.LocalityUnknown, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return rules.LocalityUnknown, err
	}
	seq := f.seq.Add(1)
	if err := unix.Sendto(fd, routeRequest(ip, seq), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return rules.LocalityUnknown, err
	}
	buf := make([]byte, 8192)
	for {
		n, from, err := recvfromAgainOnEINTR(func() (int, unix.Sockaddr, error) { return unix.Recvfrom(fd, buf, 0) })
		if err != nil {
			return rules.LocalityUnknown, err
		}
		if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 {
			continue // not the kernel
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return rules.LocalityUnknown, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			return routeLocality(m)
		}
	}
}

// routeRequest is an RTM_GETROUTE request for the route to ip.
func routeRequest(ip netip.Addr, seq uint32) []byte {
	addr := ip.AsSlice()
	family, bits := byte(unix.AF_INET), byte(32)
	if ip.Is6() {
		family, bits = unix.AF_INET6, 128
	}
	attrLen := unix.SizeofRtAttr + len(addr)
	total := unix.SizeofNlMsghdr + unix.SizeofRtMsg + rtaAlign(attrLen)
	b := make([]byte, total)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], uint32(total))
	ne.PutUint16(b[4:], unix.RTM_GETROUTE)
	ne.PutUint16(b[6:], unix.NLM_F_REQUEST)
	ne.PutUint32(b[8:], seq)
	rt := b[unix.SizeofNlMsghdr:]
	rt[0], rt[1] = family, bits // rtm_family, rtm_dst_len
	at := rt[unix.SizeofRtMsg:]
	ne.PutUint16(at[0:], uint16(attrLen))
	ne.PutUint16(at[2:], unix.RTA_DST)
	copy(at[unix.SizeofRtAttr:], addr)
	return b
}

func rtaAlign(n int) int { return (n + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1) }

// routeLocality reads the answer to a route request.
func routeLocality(m syscall.NetlinkMessage) (rules.Locality, error) {
	switch m.Header.Type {
	case unix.NLMSG_ERROR:
		if len(m.Data) >= 4 {
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return rules.LocalityUnknown, fmt.Errorf("route lookup: %w", syscall.Errno(-code))
			}
		}
		return rules.LocalityUnknown, errors.New("route lookup: no route in the answer")
	case unix.RTM_NEWROUTE:
	default:
		return rules.LocalityUnknown, fmt.Errorf("route lookup: answer of type %d", m.Header.Type)
	}
	if len(m.Data) < unix.SizeofRtMsg {
		return rules.LocalityUnknown, errors.New("route lookup: short answer")
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return rules.LocalityUnknown, err
	}
	return localityOf(m.Data[7], attrs), nil // rtm_type
}

// localityOf is the locality a route of type typ with attrs gives.
func localityOf(typ byte, attrs []syscall.NetlinkRouteAttr) rules.Locality {
	switch typ {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST, unix.RTN_MULTICAST:
		return rules.LocalityLocal
	case unix.RTN_UNICAST:
		l := rules.LocalityLocal
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_GATEWAY, unix.RTA_VIA:
				l = rules.LocalityRemote
			case unix.RTA_MULTIPATH:
				// Next hops of their own, some maybe on a link: not read.
				return rules.LocalityUnknown
			}
		}
		return l
	}
	return rules.LocalityUnknown
}

// eintrTries bounds how often a call cut short by a signal is tried again.
const eintrTries = 10

// recvfromAgainOnEINTR runs recv again while a signal cut it short, at most
// eintrTries times, then returns its error. A socket with a receive
// timeout is not restarted after a signal, and the Go runtime signals its
// own threads.
func recvfromAgainOnEINTR(recv func() (int, unix.Sockaddr, error)) (int, unix.Sockaddr, error) {
	n, from, err := recv()
	for range eintrTries {
		if !errors.Is(err, unix.EINTR) {
			break
		}
		n, from, err = recv()
	}
	return n, from, err
}
