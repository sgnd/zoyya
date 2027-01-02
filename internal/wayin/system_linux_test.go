package wayin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// procTree is a copy of /proc made of plain files and links in a folder of
// the test.
type procTree struct {
	t    *testing.T
	root string
}

func newProcTree(t *testing.T) procTree { return procTree{t: t, root: t.TempDir()} }

func (p procTree) link(path, target string) {
	p.t.Helper()
	full := filepath.Join(p.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		p.t.Fatal(err)
	}
}

func (p procTree) file(path, content string) {
	p.t.Helper()
	full := filepath.Join(p.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p procTree) system(lim limits) linuxSystem { return linuxSystem{proc: p.root, lim: lim} }

// A tun device is named by its holder only in zoyyad's own network
// namespace: a holder of a device with the same name in another namespace
// is passed over, and when it is the only one, the answer says so.
func TestTunHolderOnlyInThisNetworkNamespace(t *testing.T) {
	p := newProcTree(t)
	p.link("self/ns/net", "net:[4026531840]")
	p.link("100/fd/3", "/dev/net/tun")
	p.file("100/fdinfo/3", "pos:\t0\niff:\ttun0\n")
	p.link("100/ns/net", "net:[4026532999]")
	sys := p.system(defaultLimits)
	if pid, err := sys.TunHolder("tun0"); !errors.Is(err, errOtherNamespace) {
		t.Fatalf("TunHolder = %d, %v; want errOtherNamespace", pid, err)
	}
	p.link("200/fd/4", "/dev/net/tun")
	p.file("200/fdinfo/4", "iff:\ttun1\n")
	p.link("200/fd/5", "/dev/net/tun")
	p.file("200/fdinfo/5", "iff:\ttun0\n")
	p.link("200/ns/net", "net:[4026531840]")
	if pid, err := sys.TunHolder("tun0"); err != nil || pid != 200 {
		t.Fatalf("TunHolder = %d, %v; want 200", pid, err)
	}
	if _, err := sys.TunHolder("tun9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a device nobody holds: %v", err)
	}
}

// A read that reaches its bound leaves the flows unread, never a partial
// answer: more descriptors than the bound, a table larger than its bound,
// a table line past maxLine. A table that is not there holds no socket.
func TestFlowsPastABoundAreUnread(t *testing.T) {
	p := newProcTree(t)
	p.link("300/fd/1", "socket:[11]")
	p.link("300/fd/2", "socket:[12]")
	lim := limits{table: 1 << 20, procFDs: 2, scanFDs: 100}
	if _, unread, err := p.system(lim).Flows(300); err != nil || unread {
		t.Fatalf("two descriptors, no table: unread %v, %v", unread, err)
	}
	lim.procFDs = 1
	if _, unread, _ := p.system(lim).Flows(300); !unread {
		t.Error("past the bound of descriptors: not unread")
	}
	lim.procFDs = 2
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	p.file("300/net/tcp", header)
	if _, unread, _ := p.system(lim).Flows(300); unread {
		t.Error("a table within its bound: unread")
	}
	p.file("300/net/udp6", header+
		"   0: 00000000:A2BA 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11 2 0 0\n")
	if _, unread, _ := p.system(lim).Flows(300); !unread {
		t.Error("a UDP socket with no fixed peer: not unread")
	}
	p.file("300/net/udp6", header)
	lim.table = int64(len(header) - 1)
	if _, unread, _ := p.system(lim).Flows(300); !unread {
		t.Error("a table past its bound of bytes: not unread")
	}
	lim.table = 1 << 20
	p.file("300/net/udp", header+"   0: "+strings.Repeat("0", maxLine)+"\n")
	if _, unread, _ := p.system(lim).Flows(300); !unread {
		t.Error("a table line past maxLine: not unread")
	}
}

// A socket table past its bound finds no owner, and says why: not a
// socket nobody holds.
func TestSocketOwnerOfATableReadInPart(t *testing.T) {
	p := newProcTree(t)
	p.file("net/tcp", strings.Repeat("x", 64))
	_, err := p.system(limits{table: 32, procFDs: 10, scanFDs: 100}).SocketOwner(netip.MustParseAddrPort("127.0.0.1:40000"))
	if !errors.Is(err, errCut) {
		t.Fatalf("SocketOwner = %v; want errCut", err)
	}
	if b, err := readBounded(filepath.Join(p.root, "net/tcp"), 64); err != nil || len(b) != 64 {
		t.Fatalf("a file of exactly its bound: %d bytes, %v", len(b), err)
	}
}

// The scan of the descriptors of every process stops at its bound and says
// so: not a device nobody holds.
func TestAScanPastItsBoundSaysSo(t *testing.T) {
	p := newProcTree(t)
	p.link("self/ns/net", "net:[4026531840]")
	p.link("100/ns/net", "net:[4026531840]")
	p.link("100/fd/1", "/dev/null")
	p.link("100/fd/2", "/dev/net/tun")
	p.file("100/fdinfo/2", "iff:\ttun0\n")
	lim := limits{table: 1 << 20, procFDs: 10, scanFDs: 2}
	if pid, err := p.system(lim).TunHolder("tun0"); err != nil || pid != 100 {
		t.Fatalf("within the bound: %d, %v; want 100", pid, err)
	}
	lim.scanFDs = 1
	if _, err := p.system(lim).TunHolder("tun0"); !errors.Is(err, errCut) {
		t.Fatalf("past the bound: %v; want errCut", err)
	}
}

// More endpoints than maxEndpoints answer those read and errCut. A name
// that is not a plain interface name never reaches wg.
func TestWireGuardPeersOfAnAnswerReadInPart(t *testing.T) {
	var b strings.Builder
	for i := range maxEndpoints + 1 {
		fmt.Fprintf(&b, "k%d\t198.51.%d.%d:51820\n", i, i/256, i%256)
	}
	runs := 0
	sys := linuxSystem{run: func(context.Context, string, ...string) ([]byte, error) {
		runs++
		return []byte(b.String()), nil
	}}
	if eps, err := sys.WireGuardPeers("wg0"); !errors.Is(err, errCut) || len(eps) != maxEndpoints {
		t.Errorf("%d endpoints, %v; want %d and errCut", len(eps), err, maxEndpoints)
	}
	if _, err := sys.WireGuardPeers("-x"); !errors.Is(err, ErrNotFound) || runs != 1 {
		t.Errorf("a name that is not plain: %v after %d runs of wg; want ErrNotFound and one", err, runs)
	}
}

// The owner of a socket is the holder of the open connection at that local
// end: not of a closing one, one no process holds, or another connection.
func TestSocketOwnerTakesTheOpenConnectionAtTheAddress(t *testing.T) {
	littleEndian(t)
	p := newProcTree(t)
	row := func(local, state, inode string) string {
		return "   0: " + local + " 0100007F:0016 " + state + " 00000000:00000000 00:00000000 00000000  1000        0 " + inode + " 1 0\n"
	}
	p.file("net/tcp", "  sl  local_address rem_address   st\n"+
		row("0100007F:9C40", "01", "11")+ // the connection asked for
		row("0100007F:9C40", "06", "12")+ // closing
		row("0100007F:9C40", "01", "0")+ // held by no process
		row("0100007F:9C41", "01", "13")) // another port
	p.link("100/fd/3", "socket:[11]")
	p.link("101/fd/3", "socket:[12]")
	p.link("102/fd/3", "socket:[13]")
	pid, err := p.system(defaultLimits).SocketOwner(netip.MustParseAddrPort("127.0.0.1:40000"))
	if err != nil || pid != 100 {
		t.Fatalf("SocketOwner = %d, %v; want 100", pid, err)
	}
}
