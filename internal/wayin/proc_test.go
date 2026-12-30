package wayin

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// littleEndian: the tables below are written as a little-endian machine
// (x86, arm64) writes them.
func littleEndian(t *testing.T) {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the /proc samples are of a little-endian machine")
	}
}

// A sample of /proc/net/tcp: sshd listening on 22, its session from
// 192.0.2.9, and one connection this machine opened to 203.0.113.9:443.
const tcpSample = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0500000A:0016 0900000A:9C42 01 00000000:00000000 02:000A7B8E 00000000     0        0 1002 4 0000000000000000 20 4 30 10 -1
   2: 0500000A:9C41 097100CB:01BB 01 00000000:00000000 02:000A7B8E 00000000     0        0 1003 4 0000000000000000 20 4 30 10 -1
   3: 0100007F:9C40 0100007F:0016 01 00000000:00000000 00:00000000 00000000  1000        0 1004 1 0000000000000000 20 4 30 10 -1
   x: not a line
`

// A sample of /proc/net/udp6: one socket with a fixed peer
// ([2001:db8::7]:51820) and one with none.
const udp6Sample = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  0: 00000000000000000000000000000000:A2B9 B80D0120000000000000000007000000:CA6C 01 00000000:00000000 00:00000000 00000000     0        0 2001 2 0000000000000000 0
  1: 00000000000000000000000000000000:A2BA 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2002 2 0000000000000000 0
`

func TestParseTableReadsTheKernelsLines(t *testing.T) {
	littleEndian(t)
	got, whole := parseTable([]byte(tcpSample))
	if !whole {
		t.Fatal("the sample did not read whole")
	}
	want := []socket{
		{netip.MustParseAddrPort("0.0.0.0:22"), netip.MustParseAddrPort("0.0.0.0:0"), stateListen, 1001},
		{netip.MustParseAddrPort("10.0.0.5:22"), netip.MustParseAddrPort("10.0.0.9:40002"), stateEstablished, 1002},
		{netip.MustParseAddrPort("10.0.0.5:40001"), netip.MustParseAddrPort("203.0.113.9:443"), stateEstablished, 1003},
		{netip.MustParseAddrPort("127.0.0.1:40000"), netip.MustParseAddrPort("127.0.0.1:22"), stateEstablished, 1004},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parseTable =\n%v\nwant\n%v", got, want)
	}
	got6, _ := parseTable([]byte(udp6Sample))
	if len(got6) != 2 || got6[0].remote != netip.MustParseAddrPort("[2001:db8::7]:51820") || got6[0].inode != 2001 {
		t.Fatalf("udp6: %v", got6)
	}
}

// The flows of a process are its own sockets that leave the machine: a TCP
// connection it opened and a UDP socket with a fixed peer. The session
// into sshd's listening port, loopback and a socket of another process are
// not; a UDP socket with no fixed peer marks the rest unread.
func TestFlowsOfKeepOnlyOutgoingConnections(t *testing.T) {
	littleEndian(t)
	tcp, _ := parseTable([]byte(tcpSample))
	udp6, _ := parseTable([]byte(udp6Sample))
	listen := listenPorts(tcp)
	all := map[uint64]bool{1001: true, 1002: true, 1003: true, 1004: true, 2001: true, 2002: true}
	flows, unread := flowsOf(TCP, tcp, all, listen)
	if want := []Flow{{netip.MustParseAddrPort("203.0.113.9:443"), TCP}}; !slices.Equal(flows, want) || unread {
		t.Errorf("tcp flows %v unread %v; want %v", flows, unread, want)
	}
	flows, unread = flowsOf(UDP, udp6, all, listen)
	if want := []Flow{{netip.MustParseAddrPort("[2001:db8::7]:51820"), UDP}}; !slices.Equal(flows, want) || !unread {
		t.Errorf("udp flows %v unread %v; want %v and unread", flows, unread, want)
	}
	if flows, unread := flowsOf(UDP, udp6, map[uint64]bool{2001: true}, listen); len(flows) != 1 || unread {
		t.Errorf("only the socket with a peer: %v unread %v", flows, unread)
	}
	if flows, _ := flowsOf(TCP, tcp, map[uint64]bool{}, listen); len(flows) != 0 {
		t.Errorf("another process's sockets: %v", flows)
	}
	const synSent = 0x02 // a connection not open yet
	opening := []socket{{netip.MustParseAddrPort("10.0.0.5:40003"), netip.MustParseAddrPort("203.0.113.9:443"), synSent, 1005}}
	if flows, _ := flowsOf(TCP, opening, map[uint64]bool{1005: true}, listen); len(flows) != 0 {
		t.Errorf("a connection not open yet: %v", flows)
	}
}

func TestTheSmallTextsOfProcAndSys(t *testing.T) {
	if n, ok := socketInode("socket:[12345]"); !ok || n != 12345 {
		t.Errorf("socketInode = %d %v", n, ok)
	}
	for _, bad := range []string{"pipe:[1]", "socket:[x]", "socket:[12", "/dev/net/tun"} {
		if _, ok := socketInode(bad); ok {
			t.Errorf("socketInode(%q) took it", bad)
		}
	}
	if got := iffOf([]byte("pos:\t0\nflags:\t0104002\nmnt_id:\t25\niff:\ttailscale0\n")); got != "tailscale0" {
		t.Errorf("iffOf = %q", got)
	}
	if got := devType([]byte("DEVTYPE=wireguard\nINTERFACE=wg0\nIFINDEX=5\n")); got != "wireguard" {
		t.Errorf("devType = %q", got)
	}
	eps, whole := parseEndpoints([]byte("aGVsbG8=\t198.51.100.7:51820\nd29ybGQ=\t(none)\neHl6\t[2001:db8::7]:51820\n"))
	if want := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:51820"), netip.MustParseAddrPort("[2001:db8::7]:51820")}; !slices.Equal(eps, want) || !whole {
		t.Errorf("parseEndpoints = %v, whole %v", eps, whole)
	}
	for name, ok := range map[string]bool{"wg0": true, "tailscale0": true, "": false, "..": false, "-x": false,
		"a/b": false, "a b": false, "averyveryverylongname": false} {
		if plainName(name) != ok {
			t.Errorf("plainName(%q) = %v", name, !ok)
		}
	}
}

// A text that does not read to its end is not whole: a table line past
// maxLine, more endpoints than maxEndpoints.
func TestATextReadInPartIsNotWhole(t *testing.T) {
	long := tcpSample + "   4: " + strings.Repeat("0", maxLine) + "\n"
	if _, whole := parseTable([]byte(long)); whole {
		t.Error("a table with a line past maxLine read whole")
	}
	var b strings.Builder
	for i := range maxEndpoints + 1 {
		fmt.Fprintf(&b, "k%d\t198.51.%d.%d:51820\n", i, i/256, i%256)
	}
	eps, whole := parseEndpoints([]byte(b.String()))
	if whole || len(eps) != maxEndpoints {
		t.Errorf("%d endpoints, whole %v; want %d and not whole", len(eps), whole, maxEndpoints)
	}
	if _, whole := parseEndpoints([]byte(b.String()[:strings.LastIndex(strings.TrimSuffix(b.String(), "\n"), "\n")+1])); !whole {
		t.Error("exactly maxEndpoints endpoints did not read whole")
	}
}
