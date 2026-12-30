package wayin

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

// The reads of /proc find this test's own sockets: the owner of a
// loopback connection's client end, and a UDP socket with a fixed peer
// among the flows, without the loopback connection. Processes of other
// accounts that the test may not read are passed over.
func TestLinuxReadsTheSocketsOfAProcess(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sys := NewLinux(nil)
	client := c.LocalAddr().(*net.TCPAddr).AddrPort()
	pid, err := sys.SocketOwner(netip.AddrPortFrom(client.Addr().Unmap(), client.Port()))
	if err != nil || pid != os.Getpid() {
		t.Fatalf("SocketOwner = %d, %v; want this test, %d", pid, err, os.Getpid())
	}
	prog, err := sys.Program(os.Getpid())
	self, _ := os.Executable()
	if err != nil || prog != self {
		t.Errorf("Program = %q, %v; want %q", prog, err, self)
	}

	peer := netip.MustParseAddrPort("192.0.2.1:9")
	u, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		t.Skipf("no route for a UDP socket with a fixed peer: %v", err)
	}
	defer u.Close()
	flows, _, err := sys.Flows(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(flows, Flow{Addr: peer, Protocol: UDP}) {
		t.Errorf("Flows = %v; want %v/udp among them", flows, peer)
	}
	for _, f := range flows {
		if f.Addr.Addr().IsLoopback() {
			t.Errorf("Flows has the loopback connection %v", f)
		}
	}
	if _, err := sys.SocketOwner(netip.MustParseAddrPort("127.0.0.1:1")); err == nil {
		t.Errorf("SocketOwner found a socket nobody holds")
	}
}
