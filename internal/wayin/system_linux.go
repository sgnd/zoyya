package wayin

import (
	"context"
	"errors"
	"io"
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
	return linuxSystem{ProcTable: caller.Processes(), run: run}
}

type linuxSystem struct {
	caller.ProcTable
	run Runner
}

// Bounds of the reads.
const (
	maxTable   = 32 << 20 // one /proc/net table
	maxSmall   = 64 << 10 // an fdinfo or uevent file
	maxProcFDs = 1 << 16  // the descriptors of one process
	maxScanFDs = 1 << 20  // the descriptors of every process, in one scan
	scanTime   = 2 * time.Second
	wgTime     = 2 * time.Second
)

// errScanCut: a scan of every process's descriptors stopped at its bound.
var errScanCut = errors.New("the scan of open files stopped at its bound")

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

func (linuxSystem) TunHolder(name string) (int, error) {
	return scanFDs(func(pid int, fd, link string) bool {
		if link != "/dev/net/tun" {
			return false
		}
		b, err := readBounded("/proc/"+strconv.Itoa(pid)+"/fdinfo/"+fd, maxSmall)
		return err == nil && iffOf(b) == name
	})
}

func (linuxSystem) SocketOwner(addr netip.AddrPort) (int, error) {
	var inode uint64
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := readBounded(name, maxTable)
		if err != nil {
			continue
		}
		for _, s := range parseTable(b) {
			if s.local == addr && s.state == stateEstablished && s.inode != 0 {
				inode = s.inode
			}
		}
	}
	if inode == 0 {
		return 0, ErrNotFound
	}
	want := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	return scanFDs(func(_ int, _, link string) bool { return link == want })
}

func (linuxSystem) Program(pid int) (string, error) {
	p, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, " (deleted)"), nil
}

func (linuxSystem) Flows(pid int) ([]Flow, bool, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	fds, err := os.ReadDir(dir + "/fd")
	if err != nil {
		return nil, false, err
	}
	mine := map[uint64]bool{}
	for i, fd := range fds {
		if i == maxProcFDs {
			break
		}
		link, err := os.Readlink(dir + "/fd/" + fd.Name())
		if err != nil {
			continue
		}
		if n, ok := socketInode(link); ok {
			mine[n] = true
		}
	}
	// The tables of the process's own network namespace.
	table := func(name string) []socket {
		b, err := readBounded(dir+"/net/"+name, maxTable)
		if err != nil {
			return nil
		}
		return parseTable(b)
	}
	tcp4, tcp6, udp4, udp6 := table("tcp"), table("tcp6"), table("udp"), table("udp6")
	listen := listenPorts(tcp4, tcp6)
	var flows []Flow
	unread := false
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
	return parseEndpoints(b), nil
}

// scanFDs walks the open descriptors of every process and returns the first
// process with one that match takes: its id, the descriptor's number and
// where its link points. A process it may not read is passed over. Past
// maxScanFDs descriptors or scanTime it stops with errScanCut.
func scanFDs(match func(pid int, fd, link string) bool) (int, error) {
	procs, err := os.ReadDir("/proc")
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
		dir := "/proc/" + p.Name() + "/fd/"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			n++
			if n > maxScanFDs || (n%1024 == 0 && time.Now().After(end)) {
				return 0, errScanCut
			}
			link, err := os.Readlink(dir + fd.Name())
			if err == nil && match(pid, fd.Name(), link) {
				return pid, nil
			}
		}
	}
	return 0, ErrNotFound
}

// readBounded reads the file at path, at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}
