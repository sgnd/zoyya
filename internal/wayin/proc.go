package wayin

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

// The texts below are those Linux writes in /proc, /sys and the output of
// `wg`. They are read here, without platform code, so every system tests
// them.

// socket is one line of a /proc/net table of TCP or UDP sockets.
type socket struct {
	local, remote netip.AddrPort
	state         uint8
	inode         uint64
}

// The states of a socket in those tables.
const (
	stateEstablished uint8 = 0x01
	stateListen      uint8 = 0x0A
)

// maxSockets bounds the lines read from one table.
const maxSockets = 1 << 20

// maxLine bounds one line of a table.
const maxLine = 4096

// parseTable reads a /proc/net/tcp, tcp6, udp or udp6 table. The first line
// is the header; a line that does not parse is skipped. whole is false when
// the read stopped before the end: a line past maxLine, or more sockets
// than maxSockets.
func parseTable(b []byte) (socks []socket, whole bool) {
	var out []socket
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 512), maxLine)
	for first := true; sc.Scan(); first = false {
		f := strings.Fields(sc.Text())
		if first || len(f) < 10 {
			continue
		}
		if len(out) == maxSockets {
			return out, false
		}
		local, ok1 := parseHexAddrPort(f[1])
		remote, ok2 := parseHexAddrPort(f[2])
		st, err1 := strconv.ParseUint(f[3], 16, 8)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok1 || !ok2 || err1 != nil || err2 != nil {
			continue
		}
		out = append(out, socket{local: local, remote: remote, state: uint8(st), inode: inode})
	}
	return out, sc.Err() == nil
}

// parseHexAddrPort reads an address and a port as the kernel writes them in
// /proc/net: each 32-bit word of the address in hex, in the byte order of
// the machine, then a colon and the port in hex.
func parseHexAddrPort(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok || (len(a) != 8 && len(a) != 32) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	var b [16]byte
	for w := 0; w < len(a)/8; w++ {
		v, err := strconv.ParseUint(a[w*8:w*8+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(b[w*4:], uint32(v))
	}
	addr := netip.AddrFrom16(b).Unmap()
	if len(a) == 8 {
		addr = netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

// listenPorts are the local ports of the listening TCP sockets of tables.
func listenPorts(tables ...[]socket) map[uint16]bool {
	ports := map[uint16]bool{}
	for _, t := range tables {
		for _, s := range t {
			if s.state == stateListen {
				ports[s.local.Port()] = true
			}
		}
	}
	return ports
}

// flowsOf are the far ends of the sockets of table whose inode is in mine
// that leave this machine: a TCP connection this machine opened
// (established, from a port no TCP socket listens on) and a UDP socket with
// a fixed peer. unread says one of mine is a UDP socket with no fixed peer,
// whose far ends the table does not show.
func flowsOf(proto uint8, table []socket, mine map[uint64]bool, listen map[uint16]bool) (flows []Flow, unread bool) {
	for _, s := range table {
		if !mine[s.inode] {
			continue
		}
		r := s.remote.Addr()
		if !r.IsValid() || r.IsUnspecified() || s.remote.Port() == 0 {
			unread = unread || proto == UDP
			continue
		}
		if r.IsLoopback() {
			continue
		}
		if proto == TCP && (s.state != stateEstablished || listen[s.local.Port()]) {
			continue
		}
		flows = append(flows, Flow{Addr: s.remote, Protocol: proto})
	}
	return flows, unread
}

// socketInode is the inode of a link in /proc/PID/fd that names a socket
// ("socket:[12345]").
func socketInode(link string) (uint64, bool) {
	v, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
	return n, err == nil && strings.HasSuffix(v, "]")
}

// iffOf is the interface a tun descriptor is attached to, from its
// /proc/PID/fdinfo text ("iff:\ttailscale0").
func iffOf(fdinfo []byte) string {
	for _, line := range strings.Split(string(fdinfo), "\n") {
		if v, ok := strings.CutPrefix(line, "iff:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// devType is the DEVTYPE of an interface's uevent text in /sys.
func devType(uevent []byte) string {
	for _, line := range strings.Split(string(uevent), "\n") {
		if v, ok := strings.CutPrefix(line, "DEVTYPE="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// maxEndpoints bounds the endpoints read from `wg show NAME endpoints`.
const maxEndpoints = 4096

// parseEndpoints reads the output of `wg show NAME endpoints`: a public key,
// a tab and the endpoint on each line; a peer with no endpoint says
// "(none)" and is skipped. whole is false when there were more endpoints
// than maxEndpoints.
func parseEndpoints(b []byte) (eps []netip.AddrPort, whole bool) {
	var out []netip.AddrPort
	for _, line := range strings.Split(string(b), "\n") {
		_, ep, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		ap, err := netip.ParseAddrPort(strings.TrimSpace(ep))
		if err != nil {
			continue
		}
		if len(out) == maxEndpoints {
			return out, false
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port()))
	}
	return out, true
}

// plainName reports whether name can be an interface name that is safe in
// a path below /sys/class/net and as an argument: no separator, no space,
// no leading dash, not . or .., at most 15 bytes.
func plainName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." || strings.HasPrefix(name, "-") {
		return false
	}
	return !strings.ContainsAny(name, "/:\x00 \t\n")
}
