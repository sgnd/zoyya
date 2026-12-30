package wayin

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
)

// Runner runs a program of the system's own folders with its arguments,
// without a shell, and gives its output, as service.Exec.Output does.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// NewLinux is the look of this machine: /proc, /sys, and `wg` through run
// for the endpoints of a WireGuard interface. run nil: those are not read.
// zoyyad reads other accounts' processes with CAP_SYS_PTRACE and
// CAP_DAC_READ_SEARCH; a process it may not read is passed over.
func NewLinux(run Runner) System {
	return linuxSystem{ProcTable: caller.Processes(), run: run, proc: "/proc", lim: defaultLimits}
}

type linuxSystem struct {
	caller.ProcTable
	run Runner
	// proc is the folder of the process tree: /proc, or a test's copy.
	proc string
	lim  limits
}

// limits bound the reads. A read that reaches one stops with errCut, and
// what it was for counts as not read: never as a partial answer.
type limits struct {
	table   int64 // bytes of one /proc/net table
	procFDs int   // descriptors of one process
	scanFDs int   // descriptors of every process, in one scan
}

var defaultLimits = limits{table: 32 << 20, procFDs: 1 << 16, scanFDs: 1 << 20}

// Bounds of the reads that are not tables or descriptors.
const (
	maxSmall = 64 << 10 // an fdinfo or uevent file
	scanTime = 2 * time.Second
	wgTime   = 2 * time.Second
)

// errCut: a read stopped at its bound, so what it read is not whole.
var errCut = errors.New("a read stopped at its bound")

// errOtherNamespace: the tun device's only holders found are in another
// network namespace than zoyyad's, whose rules do not judge their flows.
var errOtherNamespace = errors.New("the tun device is held only in another network namespace")

func (linuxSystem) Interface(addr netip.Addr) (string, Via, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", "", err
	}
	addr = addr.WithZone("").Unmap()
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if ok && ip.Unmap() == addr {
				return ifc.Name, viaOf(ifc.Name), nil
			}
		}
	}
	return "", "", ErrNotFound
}

// viaOf is the kind of tunnel the interface name is: WireGuard by its
// uevent, a tun device by its tun_flags, else "".
func viaOf(name string) Via {
	if !plainName(name) {
		return ""
	}
	dir := filepath.Join("/sys/class/net", name)
	if b, err := readBounded(filepath.Join(dir, "uevent"), maxSmall); err == nil && devType(b) == "wireguard" {
		return WireGuard
	}
	if _, err := os.Stat(filepath.Join(dir, "tun_flags")); err == nil {
		return Tun
	}
	return ""
}

// TunHolder is the process that holds the tun device name in zoyyad's own
// network namespace: a device of that name in another namespace is another
// device. When only holders in other namespaces are found, it answers
// errOtherNamespace.
func (s linuxSystem) TunHolder(name string) (int, error) {
	self, err := os.Readlink(s.proc + "/self/ns/net")
	if err != nil {
		return 0, err
	}
	other := false
	pid, err := s.scanFDs(func(pid int, fd, link string) bool {
		if link != "/dev/net/tun" {
			return false
		}
		dir := s.proc + "/" + strconv.Itoa(pid)
		b, err := readBounded(dir+"/fdinfo/"+fd, maxSmall)
		if err != nil || iffOf(b) != name {
			return false
		}
		if ns, err := os.Readlink(dir + "/ns/net"); err != nil || ns != self {
			other = true
			return false
		}
		return true
	})
	if errors.Is(err, ErrNotFound) && other {
		return 0, errOtherNamespace
	}
	return pid, err
}

func (s linuxSystem) SocketOwner(addr netip.AddrPort) (int, error) {
	var inode uint64
	for _, name := range []string{"tcp", "tcp6"} {
		socks, err := s.table(s.proc + "/net/" + name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for _, so := range socks {
			if so.local == addr && so.state == stateEstablished && so.inode != 0 {
				inode = so.inode
			}
		}
	}
	if inode == 0 {
		return 0, ErrNotFound
	}
	want := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	return s.scanFDs(func(_ int, _, link string) bool { return link == want })
}

func (s linuxSystem) Program(pid int) (string, error) {
	p, err := os.Readlink(s.proc + "/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, " (deleted)"), nil
}

// Flows reads the sockets of process pid. Past the bound of its
// descriptors, or with a table that did not read whole, unread is true.
func (s linuxSystem) Flows(pid int) ([]Flow, bool, error) {
	dir := s.proc + "/" + strconv.Itoa(pid)
	fds, err := os.ReadDir(dir + "/fd")
	if err != nil {
		return nil, false, err
	}
	unread := len(fds) > s.lim.procFDs
	mine := map[uint64]bool{}
	for _, fd := range fds[:min(len(fds), s.lim.procFDs)] {
		link, err := os.Readlink(dir + "/fd/" + fd.Name())
		if err != nil {
			continue
		}
		if n, ok := socketInode(link); ok {
			mine[n] = true
		}
	}
	// The tables of the process's own network namespace. One that is not
	// there (no IPv6) holds no socket; one that did not read whole leaves
	// the rest unread.
	table := func(name string) []socket {
		socks, err := s.table(dir + "/net/" + name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			unread = true
		}
		return socks
	}
	tcp4, tcp6, udp4, udp6 := table("tcp"), table("tcp6"), table("udp"), table("udp6")
	listen := listenPorts(tcp4, tcp6)
	var flows []Flow
	for _, t := range []struct {
		proto uint8
		socks []socket
	}{{TCP, tcp4}, {TCP, tcp6}, {UDP, udp4}, {UDP, udp6}} {
		f, u := flowsOf(t.proto, t.socks, mine, listen)
		flows = append(flows, f...)
		unread = unread || u
	}
	return flows, unread, nil
}

// table reads one /proc/net table whole, or answers an error: errCut past
// the bound of its bytes or of its lines.
func (s linuxSystem) table(path string) ([]socket, error) {
	b, err := readBounded(path, s.lim.table)
	if err != nil {
		return nil, err
	}
	socks, whole := parseTable(b)
	if !whole {
		return nil, errCut
	}
	return socks, nil
}

// WireGuardPeers reads the endpoints with `wg`. Past maxEndpoints it gives
// those it read and errCut.
func (s linuxSystem) WireGuardPeers(name string) ([]netip.AddrPort, error) {
	if s.run == nil || !plainName(name) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), wgTime)
	defer cancel()
	b, err := s.run(ctx, "wg", "show", name, "endpoints")
	if err != nil {
		return nil, err
	}
	eps, whole := parseEndpoints(b)
	if !whole {
		return eps, errCut
	}
	return eps, nil
}

// scanFDs walks the open descriptors of every process and returns the first
// process with one that match takes: its id, the descriptor's number and
// where its link points. A process it may not read is passed over. Past
// the bound of descriptors or scanTime it stops with errCut.
func (s linuxSystem) scanFDs(match func(pid int, fd, link string) bool) (int, error) {
	procs, err := os.ReadDir(s.proc)
	if err != nil {
		return 0, err
	}
	end := time.Now().Add(scanTime)
	n := 0
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || pid < 1 {
			continue
		}
		dir := s.proc + "/" + p.Name() + "/fd/"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			n++
			if n > s.lim.scanFDs || (n%1024 == 0 && time.Now().After(end)) {
				return 0, errCut
			}
			link, err := os.Readlink(dir + fd.Name())
			if err == nil && match(pid, fd.Name(), link) {
				return pid, nil
			}
		}
	}
	return 0, ErrNotFound
}

// readBounded reads the file at path whole, or answers errCut when it holds
// more than limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errCut
	}
	return b, nil
}
