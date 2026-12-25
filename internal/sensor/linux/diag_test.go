package linux

import (
	"net"
	"net/netip"
	"testing"

	"github.com/mdlayher/netlink"
)

// A sock_diag request whose answer nobody read, as after a request that
// timed out, leaves that answer on the socket. The next request of the
// join reads it, fails, and closes the socket; the one after it dials a
// new socket and finds the TCP socket. Without the close, every request
// after the late answer failed, so the worker joined each flow to
// "lookup failed".
func TestADiagSourceRecoversFromALateAnswer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f := flow{
		Src:   netip.MustParseAddrPort(conn.LocalAddr().String()),
		Dst:   netip.MustParseAddrPort(conn.RemoteAddr().String()),
		Proto: protoTCP,
	}
	c, err := dialDiag(0)
	if err != nil {
		t.Fatal(err)
	}
	src := &liveSource{diag: c, q: &queue{}}
	defer src.close()
	switch _, ok, err := src.lookupTCP(f); {
	case err != nil:
		t.Fatal(err)
	case !ok: // ENOENT: the kernel has no TCP sock_diag (CONFIG_INET_DIAG), as some test kernels
		t.Skip("this kernel serves no TCP sock_diag")
	}
	if _, err := c.Send(netlink.Message{
		Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request | netlink.Dump},
		Data:   append(diagRequest(afInetDiag, protoTCP, nil), portFilter(f.Src.Port())...),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := src.lookupTCP(f); err == nil {
		t.Fatal("the lookup after the late answer did not fail; the test sent no late answer")
	}
	s, ok, err := src.lookupTCP(f)
	if err != nil || !ok {
		t.Fatalf("the lookup after that: %v, found %v; want the socket", err, ok)
	}
	if s.Src != f.Src || s.Dst != f.Dst {
		t.Fatalf("found %v to %v, want %v to %v", s.Src, s.Dst, f.Src, f.Dst)
	}
}
