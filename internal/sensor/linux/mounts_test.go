package linux

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// A mount table with every kind of line the set reads or leaves out.
const mountInfo = `22 1 0:21 / /proc rw,nosuid shared:13 - proc proc rw
30 1 0:40 / /mnt/nfs rw,relatime shared:20 - nfs 192.0.2.1:/export rw,vers=3,proto=tcp,mountaddr=192.0.2.2,addr=192.0.2.1
31 1 0:41 / /mnt/nfs4 rw,relatime - nfs4 [2001:db8::1]:/ rw,vers=4.2,clientaddr=2001:db8::9,addr=2001:db8::1
32 1 0:42 / /mnt/smb rw - cifs //files/share rw,vers=3.1.1,addr=192.0.2.3,mountaddr=192.0.2.99
33 1 0:43 / /mnt/smb3 rw - smb3 //files/share rw,addr=192.0.2.4
34 1 0:44 / /mnt/fuse rw,nosuid - fuse.nfs addr=192.0.2.5 rw,user_id=1000,addr=192.0.2.5
35 1 0:45 / /mnt/sshfs rw - fuse.sshfs host:/ rw,addr=192.0.2.6
36 1 0:46 / /mnt/space\040-\040nfs\040x\040addr=192.0.2.7 rw - ext4 /dev/sda1 rw
37 1 0:47 / /mnt/nfs4b rw - nfs4x srv:/ rw,addr=192.0.2.8
38 1 0:48 / /mnt/nfsv rw - nfs srv:/ rw,addr=::ffff:192.0.2.9,mountaddr=fe80::1%eth0
garbage line
39 1 0:49 / /x rw - nfs
`

// The set holds the addr= of each NFS, CIFS and SMB3 mount and the
// mountaddr= of NFS, read from the super options of an exact type only. A
// FUSE mount named fuse.nfs, and any address elsewhere in a line, add
// nothing.
func TestParseServers(t *testing.T) {
	var got []netip.Addr
	for a := range parseServers([]byte(mountInfo)) {
		got = append(got, a)
	}
	slices.SortFunc(got, netip.Addr.Compare)
	want := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"),
		netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("192.0.2.9"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::1"),
	}
	slices.SortFunc(want, netip.Addr.Compare)
	if !slices.Equal(got, want) {
		t.Fatalf("servers %v, want %v", got, want)
	}
}

// fakeMounts is a mount table that can change, counting its reads.
type fakeMounts struct {
	text  string
	err   error
	reads int
}

func (f *fakeMounts) read() ([]byte, error) { f.reads++; return []byte(f.text), f.err }

type mountClock struct{ t time.Time }

func (c *mountClock) now() time.Time { return c.t }

func newServers(tab *fakeMounts, clk *mountClock) *fileServers {
	return &fileServers{read: tab.read, now: clk.now}
}

const nfsLine = "30 1 0:40 / /mnt/nfs rw - nfs srv:/ rw,addr=192.0.2.1\n"

// A hit counts from a read under serversFresh old; an older one is read
// again, and a miss reads again at once, so a server that was unmounted
// leaves the set and a new mount enters it.
func TestFileServersFreshness(t *testing.T) {
	srv, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	tab, clk := &fakeMounts{text: nfsLine}, &mountClock{t: time.Unix(1000, 0)}
	s := newServers(tab, clk)
	if !s.Has(srv) || tab.reads != 1 {
		t.Fatalf("first hit: reads %d", tab.reads)
	}
	clk.t = clk.t.Add(serversFresh - time.Second)
	if !s.Has(netip.MustParseAddr("::ffff:192.0.2.1")) || tab.reads != 1 {
		t.Fatalf("a fresh hit read again: reads %d", tab.reads)
	}
	tab.text = ""
	clk.t = clk.t.Add(time.Second)
	if s.Has(srv) || tab.reads != 2 {
		t.Fatalf("an unmounted server stayed: reads %d", tab.reads)
	}
	tab.text = strings.Replace(nfsLine, "192.0.2.1", "192.0.2.2", 1)
	clk.t = clk.t.Add(time.Second)
	if !s.Has(other) || tab.reads != 3 {
		t.Fatalf("a new mount was missed: reads %d", tab.reads)
	}
}

// A read that fails, or a table too large, leaves no server.
func TestFileServersReadFails(t *testing.T) {
	srv := netip.MustParseAddr("192.0.2.1")
	tab, clk := &fakeMounts{text: nfsLine}, &mountClock{t: time.Unix(1000, 0)}
	s := newServers(tab, clk)
	if !s.Has(srv) {
		t.Fatal("no hit")
	}
	tab.err = errors.New("no such file")
	clk.t = clk.t.Add(serversFresh)
	if s.Has(srv) {
		t.Fatal("a failed read kept the old set")
	}
	tab.err, tab.text = nil, nfsLine+strings.Repeat("x", maxMountTable)
	clk.t = clk.t.Add(time.Second)
	if s.Has(srv) {
		t.Fatal("a table past the bound was read")
	}
}
