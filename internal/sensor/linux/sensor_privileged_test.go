//go:build linux && privileged

// The privileged tests load the programs into the running kernel. They run
// as root in CI (go test -tags privileged -exec sudo), and attach only to a
// cgroup made for the test; each client runs inside it and in a network
// namespace of its own, so no mistake here reaches the runner's own network.

package linux

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

const helperEnv = "ZOYYA_SENSOR_TEST_HELPER"

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		if err := helper(mode); err != nil {
			fmt.Fprintln(os.Stderr, "helper:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// clientResult is what the connect helper did.
type clientResult struct {
	PID, PPID        int
	TCP4, TCP6, UDP4 int // the ports it connected to
	// The start, in clock ticks, of the process and of the thread that
	// connected (modes thread and threads).
	LeaderTicks, ThreadTicks uint64
	Connects                 int // the UDP connects it made (mode flood only)
	// Mode swap: the child that swapped its executable, the grandchild it
	// forked, what /proc/self/exe showed the child after the swap, and
	// whether the kernel has prctl(PR_SET_MM_MAP) at all.
	Child, Grandchild   int
	Shown               string
	NoCheckpointRestore bool
	// Modes send, socket, udpconnect, udpsend: the port of the UDP send over
	// IPv6, the cookies of the sockets and the cookie of the client's
	// network namespace.
	UDP6              int
	Cookie, TCPCookie uint64
	Netns             uint64
}

// asClient is the environment of this process with the helper mode set to
// connect.
func asClient() []string { return withMode("connect") }

// withMode is the environment of this process with the helper mode set to
// mode. The first of two equal names would win in the program that execs,
// so the old one is taken out.
func withMode(mode string) []string {
	env := []string{helperEnv + "=" + mode}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, helperEnv+"=") {
			env = append(env, kv)
		}
	}
	return env
}

func helper(mode string) error {
	switch mode {
	case "connect":
		return connectClient()
	case "flood":
		return flood()
	case "thread":
		return connectFromALaterThread()
	case "mntns":
		// Show the test binary at /usr/bin/true in a mount namespace of its
		// own, and run it from there.
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return err
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if err := unix.Mount(self, "/usr/bin/true", "", unix.MS_BIND, ""); err != nil {
			return err
		}
		return syscall.Exec("/usr/bin/true", []string{"/usr/bin/true"}, asClient())
	case "overlay":
		return runFromOverlay(os.Getenv("ZOYYA_SENSOR_TEST_DIR"))
	case "threads":
		return connectAfterAThreadEnded()
	case "swap":
		return connectAfterASwap()
	case "fakeparent":
		// Show the public copy of the test binary at /usr/bin/true in a mount
		// namespace of this account's own, and run it from there as the
		// parent of a client.
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return err
		}
		if err := unix.Mount(os.Getenv(publicBinEnv), "/usr/bin/true", "", unix.MS_BIND, ""); err != nil {
			return err
		}
		return syscall.Exec("/usr/bin/true", []string{"/usr/bin/true"}, withMode("spawn"))
	case "spawn":
		cmd := exec.Command(os.Getenv(publicBinEnv), "-test.run=^$")
		cmd.Env, cmd.Stdout, cmd.Stderr = withMode("connect"), os.Stdout, os.Stderr
		return cmd.Run()
	case "sensor":
		return runSensorUntilKilled(os.Getenv("ZOYYA_SENSOR_TEST_CGROUP"))
	case "send":
		return sendClient()
	case "socket":
		return socketClient()
	case "udpconnect":
		return udpConnectClient()
	case "udpexec":
		return udpConnectThenExec()
	case "udpsend":
		return udpSendAfterExec()
	case "sendflood":
		return sendFloodThenFork()
	}
	return fmt.Errorf("no helper %q", mode)
}

// connectClient brings up the loopback of its new network namespace, then
// connects over TCP on IPv4 and IPv6 and over UDP on IPv4. It fails when
// any connect fails.
func connectClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid(), PPID: os.Getppid()}
	for _, c := range []struct {
		network, addr string
		port          *int
	}{{"tcp4", "127.0.0.1:0", &res.TCP4}, {"tcp6", "[::1]:0", &res.TCP6}} {
		ln, err := net.Listen(c.network, c.addr)
		if err != nil {
			return err
		}
		conn, err := net.Dial(c.network, ln.Addr().String())
		if err != nil {
			return fmt.Errorf("connect over %s: %w", c.network, err)
		}
		_ = conn.Close()
		_ = ln.Close()
		*c.port = ln.Addr().(*net.TCPAddr).Port
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer pc.Close()
	conn, err := net.Dial("udp4", pc.LocalAddr().String())
	if err != nil {
		return fmt.Errorf("connect over udp4: %w", err)
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	_ = conn.Close()
	res.UDP4 = pc.LocalAddr().(*net.UDPAddr).Port
	return json.NewEncoder(os.Stdout).Encode(res)
}

// sendClient sends one datagram with an address from a UDP socket that is
// not connected, over IPv4 and over IPv6.
func sendClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	for _, c := range []struct {
		network, addr string
		port          *int
	}{{"udp4", "127.0.0.1:0", &res.UDP4}, {"udp6", "[::1]:0", &res.UDP6}} {
		to, err := net.ListenPacket(c.network, c.addr)
		if err != nil {
			return err
		}
		from, err := net.ListenPacket(c.network, c.addr)
		if err != nil {
			return err
		}
		if _, err := from.WriteTo([]byte("x"), to.LocalAddr()); err != nil {
			return fmt.Errorf("send over %s: %w", c.network, err)
		}
		_ = from.Close()
		_ = to.Close()
		*c.port = to.LocalAddr().(*net.UDPAddr).Port
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

// cookieOf is the cookie of the socket fd, and of its network namespace.
func cookieOf(fd int) (sock, netns uint64, err error) {
	if sock, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE); err != nil {
		return 0, 0, fmt.Errorf("SO_COOKIE: %w", err)
	}
	if netns, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE); err != nil {
		return 0, 0, fmt.Errorf("SO_NETNS_COOKIE: %w", err)
	}
	return sock, netns, nil
}

// waitForTheTest reads stdin up to the next line, or to its end: the test
// says so when it has looked at the client's sockets.
func waitForTheTest(in *bufio.Reader) {
	_, _ = in.ReadString('\n')
}

// socketClient makes a UDP socket over IPv4 and a TCP socket over IPv6,
// says their cookies, waits for the test, closes both, says "closed", and
// waits for the end of stdin.
func socketClient() error {
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	tcp, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	if res.Cookie, res.Netns, err = cookieOf(udp); err != nil {
		return err
	}
	if res.TCPCookie, _, err = cookieOf(tcp); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	in := bufio.NewReader(os.Stdin)
	waitForTheTest(in)
	if err := errors.Join(unix.Close(udp), unix.Close(tcp)); err != nil {
		return err
	}
	fmt.Println("closed")
	waitForTheTest(in)
	return nil
}

// udpConnectClient connects one UDP socket over IPv4 twice, to port 9 and
// then to port 10, says its cookie, and waits for the end of stdin.
func udpConnectClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, port := range []int{9, 10} {
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			return fmt.Errorf("connect over udp4 to port %d: %w", port, err)
		}
	}
	res := clientResult{PID: os.Getpid(), UDP4: 10}
	if res.Cookie, res.Netns, err = cookieOf(fd); err != nil {
		return err
	}
	if res.LeaderTicks, err = ticksOf("/proc/self/stat"); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	waitForTheTest(bufio.NewReader(os.Stdin))
	return nil
}

// udpFDEnv names, for the helper udpsend, the socket it inherited.
const udpFDEnv = "ZOYYA_SENSOR_TEST_FD"

// udpConnectThenExec connects a UDP socket over IPv4, then runs exec in the
// same process, as `bash -c 'x 3<>/dev/udp/h/p'` does: the socket stays
// open across the exec (no close-on-exec), and the program after the exec
// sends on it. The exec runs the same file again, so only the time of the
// exec tells the two programs apart.
func udpConnectThenExec() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return fmt.Errorf("connect over udp4: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, []string{self, "-test.run=^$"}, append(withMode("udpsend"), udpFDEnv+"="+strconv.Itoa(fd)))
}

// udpSendAfterExec sends on the socket it inherited, says its cookie, and
// waits for the end of stdin, so its exec entry stays.
func udpSendAfterExec() error {
	fd, err := strconv.Atoi(os.Getenv(udpFDEnv))
	if err != nil {
		return err
	}
	if _, err := unix.Write(fd, []byte("x")); err != nil {
		return fmt.Errorf("send on the inherited socket: %w", err)
	}
	res := clientResult{PID: os.Getpid()}
	if res.Cookie, res.Netns, err = cookieOf(fd); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	waitForTheTest(bufio.NewReader(os.Stdin))
	return nil
}

// sendFloodThenFork sends floodConnects datagrams with an address from one
// UDP socket that is not connected, then runs a child that connects (mode
// connect), and says its own PID, the child's and how many it sent.
func sendFloodThenFork() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	to, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer to.Close()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrInet4{Port: to.LocalAddr().(*net.UDPAddr).Port, Addr: [4]byte{127, 0, 0, 1}}
	for range floodConnects {
		// A full receive buffer drops the datagram, not the send.
		if err := unix.Sendto(fd, []byte("x"), 0, sa); err != nil {
			return fmt.Errorf("send over udp4: %w", err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env, cmd.Stderr = withMode("connect"), os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("the child: %w", err)
	}
	var child clientResult
	if err := json.Unmarshal(b, &child); err != nil {
		return fmt.Errorf("the child said %q: %w", b, err)
	}
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Child: child.PID, Connects: floodConnects})
}

// floodConnects is how many connects the flood helper makes: half again as
// many as the ring "events" holds.
const floodConnects = 60_000

// flood connects a UDP socket floodConnects times. A UDP connect only sets
// the peer and sends nothing, so it is quick and needs no listener.
func flood() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	to := &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}
	for range floodConnects {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		err = unix.Connect(fd, to)
		_ = unix.Close(fd)
		if err != nil {
			return fmt.Errorf("connect over udp4: %w", err)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Connects: floodConnects})
}

// loopbackUp brings up the loopback of the client's new network namespace.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err == nil {
		err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr)
	}
	if err == nil {
		ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
		err = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
	}
	if err != nil {
		return fmt.Errorf("bringing up lo: %w", err)
	}
	return nil
}

func ticksOf(stat string) (uint64, error) {
	b, err := os.ReadFile(stat)
	if err != nil {
		return 0, err
	}
	st, err := sensor.ParseStat(b)
	return st.StartTicks, err
}

// connectFromALaterThread waits, then pins goroutines to threads of their
// own until one runs on a thread started at a later clock tick than the
// process, and connects over TCP on IPv4 from that thread. Each pinned
// goroutine keeps its thread until the end, so the runtime must start new
// ones.
func connectFromALaterThread() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	leader, err := ticksOf("/proc/self/stat")
	if err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	type outcome struct {
		thread uint64
		err    error
	}
	done := make(chan outcome)
	release := make(chan struct{})
	defer close(release)
	for range 64 {
		go func() {
			runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
			o := outcome{}
			o.thread, o.err = ticksOf(fmt.Sprintf("/proc/self/task/%d/stat", unix.Gettid()))
			if o.err == nil && o.thread != leader {
				var conn net.Conn
				if conn, o.err = net.Dial("tcp4", ln.Addr().String()); o.err == nil {
					_ = conn.Close()
				}
			}
			done <- o
			<-release
		}()
		o := <-done
		if o.err != nil {
			return fmt.Errorf("connect from a later thread: %w", o.err)
		}
		if o.thread != leader {
			res := clientResult{PID: os.Getpid(), TCP4: ln.Addr().(*net.TCPAddr).Port, LeaderTicks: leader, ThreadTicks: o.thread}
			return json.NewEncoder(os.Stdout).Encode(res)
		}
	}
	return errors.New("no thread started later than the process")
}

// runFromOverlay copies the test binary into the lower layer of an
// overlayfs mounted in a mount namespace of its own, and runs it from there.
// The layers are on a tmpfs mounted on dir first: overlayfs refuses an upper
// layer on overlayfs (EINVAL), and in the VM of the kernel matrix the root,
// and so the test's temporary folder, is an overlayfs.
func runFromOverlay(dir string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=0700"); err != nil {
		return fmt.Errorf("mounting a tmpfs on %s: %w", dir, err)
	}
	for _, d := range []string{"lower", "upper", "work", "merged"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer self.Close()
	dst, err := os.OpenFile(filepath.Join(dir, "lower", "client"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, self); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		filepath.Join(dir, "lower"), filepath.Join(dir, "upper"), filepath.Join(dir, "work"))
	merged := filepath.Join(dir, "merged")
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		return fmt.Errorf("mounting the overlay: %w", err)
	}
	client := filepath.Join(merged, "client")
	return syscall.Exec(client, []string{client}, asClient())
}

// runSensorUntilKilled runs a sensor on cgroup, says "attached" once its
// programs are attached, and runs until it is killed.
func runSensorUntilKilled(cgroup string) error {
	s := New(Options{Cgroup: cgroup})
	errc := make(chan error, 1)
	go func() { errc <- s.Run(context.Background(), discard{}) }()
	for range 200 {
		select {
		case err := <-errc:
			return fmt.Errorf("the sensor stopped: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if attached(s) {
			fmt.Println("attached")
			return <-errc
		}
	}
	return fmt.Errorf("the programs were not attached: %+v", s.Checks())
}

type discard struct{}

func (discard) Observe(sensor.Event) {}

// chanSink hands events to the test; when the test does not keep up, they
// are dropped, as the log's queue drops them.
type chanSink chan sensor.Event

func (c chanSink) Observe(ev sensor.Event) {
	select {
	case c <- ev:
	default:
	}
}

func attached(s *Sensor) bool {
	for _, c := range s.Checks() {
		if c.Name == "programs" && c.Status == sensor.OK {
			return true
		}
	}
	return false
}

// testCgroup makes a cgroup for the test under the root and returns its
// path and an open handle to start clients in it.
func testCgroup(t *testing.T) (string, *os.File) {
	t.Helper()
	path := filepath.Join(rootCgroup, "zoyya-test-"+strconv.Itoa(os.Getpid())+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.Close()
		if err := os.Remove(path); err != nil {
			t.Errorf("removing the test cgroup: %v", err)
		}
	})
	return path, f
}

// startSensor runs a sensor on the test cgroup until the test ends.
func startSensor(t *testing.T, cgroup string) chanSink {
	t.Helper()
	sink, _ := watch(t, cgroup)
	return sink
}

// watch runs a sensor on the test cgroup until the test ends, and returns
// its events and the sensor.
func watch(t *testing.T, cgroup string) (chanSink, *Sensor) {
	t.Helper()
	sink := make(chanSink, 256)
	return sink, runSensor(t, cgroup, sink)
}

// runSensor runs a sensor with sink on the test cgroup until the test ends,
// and returns once its programs are attached.
func runSensor(t *testing.T, cgroup string, sink sensor.Sink) *Sensor {
	t.Helper()
	s := New(Options{Cgroup: cgroup})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, sink) }()
	t.Cleanup(func() {
		cancel()
		if err := <-errc; err != nil {
			t.Errorf("the sensor: %v", err)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for !attached(s) {
		if time.Now().After(deadline) {
			t.Fatalf("the programs were not attached: %+v", s.Checks())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s
}

// client runs the helper mode in the cgroup and a new network namespace
// (and a new mount namespace when ns says so), and returns what it did. It
// fails the test when a connect failed.
func client(t *testing.T, cg *os.File, mode string, ns uintptr, env ...string) clientResult {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(append(os.Environ(), helperEnv+"="+mode), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: unix.CLONE_NEWNET | ns}
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("the client in mode %s failed: %v", mode, err)
	}
	var res clientResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatalf("the client said %q: %v", b, err)
	}
	return res
}

// eventsOf collects the events of pid until n came or 5 seconds passed.
func eventsOf(t *testing.T, sink chanSink, pid int, n int) []sensor.Event {
	t.Helper()
	var evs []sensor.Event
	timeout := time.After(5 * time.Second)
	for len(evs) < n {
		select {
		case ev := <-sink:
			if ev.Process.PID == uint32(pid) {
				evs = append(evs, ev)
			}
		case <-timeout:
			t.Fatalf("%d events of pid %d, want %d: %+v", len(evs), pid, n, evs)
		}
	}
	return evs
}

// With the programs attached, a client in the cgroup makes every connect it
// tries, and the sensor names it: its proven path, its PID with its start
// time, where it connected.
func TestTheSensorSeesEachConnectAndAllowsIt(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	res := client(t, cg, "connect", 0)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		fmt.Sprintf("127.0.0.1:%d/6", res.TCP4):  true,
		fmt.Sprintf("::1:%d/6", res.TCP6):        true,
		fmt.Sprintf("127.0.0.1:%d/17", res.UDP4): true,
	}
	for _, ev := range eventsOf(t, sink, res.PID, len(want)) {
		key := fmt.Sprintf("%s:%d/%d", ev.IP, ev.Port, ev.Protocol)
		if !want[key] {
			t.Errorf("an event for %s, which the client did not connect to", key)
		}
		delete(want, key)
		if ev.Program.Why != sensor.WhyProven || ev.Program.Path != self {
			t.Errorf("program %+v, want the proven path %s", ev.Program, self)
		}
		if ev.Process.Start == 0 || ev.UID != 0 || ev.Cookie == 0 || ev.CgroupID == 0 {
			t.Errorf("event %+v", ev)
		}
	}
	if len(want) > 0 {
		t.Errorf("no event for %v", want)
	}
}

// A program that connects from a thread started after the process is
// still proven: the kernel records the start of the process (the thread
// group's leader), which /proc/<pid>/stat prints, not that of the thread.
func TestAConnectFromALaterThreadIsProven(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	res := client(t, cg, "thread", 0)
	if res.ThreadTicks == res.LeaderTicks {
		t.Fatalf("the client's thread started at tick %d, as the process did", res.ThreadTicks)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ev := eventsOf(t, sink, res.PID, 1)[0]
	if ev.Port != uint16(res.TCP4) || ev.Protocol != 6 {
		t.Errorf("event %+v, want TCP to port %d", ev, res.TCP4)
	}
	if ticks := ev.Process.Start / 10_000_000; ticks != res.LeaderTicks {
		t.Errorf("the recorded start is tick %d, the process started at %d (the thread at %d)",
			ticks, res.LeaderTicks, res.ThreadTicks)
	}
	if ev.Program.Why != sensor.WhyProven || ev.Program.Path != self {
		t.Errorf("program %+v, want the proven path %s", ev.Program, self)
	}
}

// The programs are not pinned and only allow, so killing the process that
// holds them changes nothing on the network: connects succeed while it runs
// and after it is gone.
func TestKillingTheSensorChangesNothingOnTheNetwork(t *testing.T) {
	path, cg := testCgroup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=sensor", "ZOYYA_SENSOR_TEST_CGROUP="+path)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "attached\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the sensor process said %q: %v", line, err)
	}
	client(t, cg, "connect", 0)
	if n := attachedPrograms(t, cg); n != len(attachments) {
		t.Fatalf("%d programs attached to the test cgroup while the sensor runs, want %d", n, len(attachments))
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	client(t, cg, "connect", 0)
	// The programs are attached as links, which end with the process. The
	// old attach would leave them on the cgroup.
	deadline := time.Now().Add(5 * time.Second)
	for attachedPrograms(t, cg) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d programs are still attached to the test cgroup after the sensor was killed", attachedPrograms(t, cg))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// attachedPrograms counts the programs on the connect hooks of cg.
func attachedPrograms(t *testing.T, cg *os.File) int {
	t.Helper()
	n := 0
	for _, a := range attachments {
		res, err := link.QueryPrograms(link.QueryOptions{Target: int(cg.Fd()), Attach: a.attach})
		if err != nil {
			t.Fatalf("querying %v: %v", a.attach, err)
		}
		n += len(res.Programs)
	}
	return n
}

// heldSink takes no event until it is closed: a reader that is stuck.
type heldSink chan struct{}

func (h heldSink) Observe(sensor.Event) { <-h }

// ringCapacity is how many connect records the ring "events" holds: each
// takes an 8-byte header and the record, rounded up to 8 bytes. The
// client's exec record comes before its connects, and the reader takes it
// before it is stuck.
const ringCapacity = (4 << 20) / (8 + recordSize)

// When zoyyad reads the ring slower than connects come, the programs count
// each record the full ring had no room for, the connect goes on, and
// doctor shows the count. The reader here takes one record and is stuck, so
// every connect past the ring's room is lost. No process record is lost:
// the client's exec record comes before the flood.
func TestRecordsLostOnAFullRingAreCounted(t *testing.T) {
	path, cg := testCgroup(t)
	held := make(heldSink)
	s := runSensor(t, path, held)
	t.Cleanup(func() { close(held) }) // runs before the sensor is stopped
	if c := checkNamed(t, s, "lost records"); c.Status != sensor.OK {
		t.Fatalf("before any connect: %+v", c)
	}
	res := client(t, cg, "flood", 0)
	n := lostCount(t, s)
	want := uint64(res.Connects - ringCapacity - 1)
	if n < want || n > uint64(res.Connects-ringCapacity) {
		t.Fatalf("%d records lost of %d connects, want %d or %d (the ring holds %d)", n, res.Connects, want, want+1, ringCapacity)
	}
	c := checkNamed(t, s, "lost records")
	if c.Status != sensor.Fail || !strings.HasPrefix(c.Message, strconv.FormatUint(n, 10)+" connect(s) since zoyyad started") {
		t.Fatalf("after %d lost: %+v", n, c)
	}
	if c := checkNamed(t, s, "lost process records"); c.Status != sensor.OK {
		t.Fatalf("process records lost: %+v", c)
	}
}

func checkNamed(t *testing.T, s *Sensor, name string) sensor.Check {
	t.Helper()
	for _, c := range s.Checks() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q: %+v", name, s.Checks())
	return sensor.Check{}
}

func lostCount(t *testing.T, s *Sensor) uint64 {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := perCPUSum(s.live.connLost, 0)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A program that shows a host path from a mount namespace of its own (here
// the test binary bind-mounted over /usr/bin/true) never gets that path. Its
// process and file pass the first step of the proof; the host lookup is the
// step that fails, because the host's /usr/bin/true is another file.
func TestAHostPathShownFromAnotherMountNamespaceIsNotProven(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	res := client(t, cg, "mntns", unix.CLONE_NEWNS)
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Path != "" || ev.Program.Why != sensor.WhyNotOnHost {
			t.Fatalf("program %+v; want the first step passed and the host lookup failed", ev.Program)
		}
		t.Logf("shown: %q", ev.Program.Shown)
	}
}

// An executable on overlayfs has the same device and inode in the kernel's
// record and through /proc/<pid>/exe, so its proof fails only at the host
// lookup (the overlay is in the client's own mount namespace), never at the
// first step. Every layer is on one tmpfs.
func TestAnExecutableOnOverlayfsKeepsItsDeviceAndInode(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	res := client(t, cg, "overlay", unix.CLONE_NEWNS, "ZOYYA_SENSOR_TEST_DIR="+t.TempDir())
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Why != sensor.WhyNotOnHost {
			t.Fatalf("program %+v; want the first step passed and the host lookup failed", ev.Program)
		}
	}
}

// publicBinEnv names, for a helper, the copy of the test binary that every
// account may run.
const publicBinEnv = "ZOYYA_SENSOR_TEST_PUBLIC_BIN"

// publicCopy copies the test binary into a folder every account may enter,
// so a client that runs as another account can run it: go test builds the
// binary in a folder of its own account only. It returns the folder and the
// copy.
//
// The folder is a tmpfs the test mounts. In the VM of the kernel matrix
// the temporary folder is on an overlayfs whose layers are on different
// file systems, where stat and the kernel's record of an executable name
// different devices and inodes, so a program there is never proven.
func publicCopy(t *testing.T) (dir, bin string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "zoyya-public-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatalf("mounting a tmpfs on %s: %v", dir, err)
	}
	t.Cleanup(func() { // runs before the folder is removed
		if err := unix.Unmount(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting %s: %v", dir, err)
		}
	})
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	bin = filepath.Join(dir, "client")
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, self); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, bin
}

// nobody is the account the unprivileged clients run as.
const nobody = 65534

// clientSpec is how to start a client.
type clientSpec struct {
	bin  string // the program; "" is the test binary
	mode string
	ns   uintptr // namespaces beyond the network namespace every client gets
	// unprivileged runs the client as nobody, root of a user namespace of
	// its own, as `unshare -Ur` does: it may set up its own network and mount
	// namespaces, and is nobody on the host.
	unprivileged bool
	env          []string
}

// runClient runs a client in the cgroup and returns what it did; it fails
// the test when the client failed.
func runClient(t *testing.T, cg *os.File, c clientSpec) clientResult {
	t.Helper()
	bin := c.bin
	if bin == "" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		bin = self
	}
	cmd := exec.Command(bin, "-test.run=^$")
	cmd.Env = append(withMode(c.mode), c.env...)
	attr := &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: unix.CLONE_NEWNET | c.ns}
	if c.unprivileged {
		attr.Cloneflags |= unix.CLONE_NEWUSER
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: nobody, Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: nobody, Size: 1}}
		attr.GidMappingsEnableSetgroups = false
		attr.Credential = &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}
	}
	cmd.SysProcAttr = attr
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("the client in mode %s failed: %v", c.mode, err)
	}
	var res clientResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatalf("the client said %q: %v", b, err)
	}
	return res
}

// newestMap opens the map named name that was made last: the one of the
// sensor this test runs. Map IDs only grow.
func newestMap(t *testing.T, name string) *ebpf.Map {
	t.Helper()
	var newest *ebpf.Map
	for id := ebpf.MapID(0); ; {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		id = next
		m, err := ebpf.NewMapFromID(next)
		if err != nil {
			continue // gone since
		}
		if info, err := m.Info(); err == nil && info.Name == name {
			if newest != nil {
				_ = newest.Close()
			}
			newest = m
			continue
		}
		_ = m.Close()
	}
	if newest == nil {
		t.Fatalf("no map %s", name)
	}
	t.Cleanup(func() { _ = newest.Close() })
	return newest
}

// connectAfterAThreadEnded starts a thread, lets it end, then connects over
// TCP on IPv4 from the process that is left.
//
// A goroutine that exits while locked to its thread ends that thread, but
// never the main thread: the Go runtime wedges the main thread instead
// (mexit), and the main goroutine waiting below leaves the main thread
// free to run the goroutine. So a goroutine that lands on the main thread
// keeps it, locked, and the next one runs on another thread, which ends.
func connectAfterAThreadEnded() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	leader, err := ticksOf("/proc/self/stat")
	if err != nil {
		return err
	}
	pid := os.Getpid()
	tids := make(chan int)
	tid := pid
	for tid == pid {
		go func() {
			runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
			tids <- unix.Gettid()
			if unix.Gettid() == pid {
				select {} // keep the main thread, so the next goroutine runs on another
			}
		}()
		tid = <-tids
	}
	task := fmt.Sprintf("/proc/self/task/%d", tid)
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(task); errors.Is(err, os.ErrNotExist) {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the thread %s of process %d did not end", task, pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return fmt.Errorf("connect after a thread ended: %w", err)
	}
	_ = conn.Close()
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), TCP4: ln.Addr().(*net.TCPAddr).Port, LeaderTicks: leader})
}

// An exec right before a connect finds its entry, and a process keeps its
// entry when one of its threads ends: its connect after that is proven,
// not "no exec record". When its last thread ends, the entry goes.
func TestAProcessKeepsItsExecEntryUntilItsLastThreadEnds(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	execMap := newestMap(t, execMapName)
	res := runClient(t, cg, clientSpec{mode: "threads"})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ev := eventsOf(t, sink, res.PID, 1)[0]
	if ev.Program.Why != sensor.WhyProven || ev.Program.Path != self {
		t.Fatalf("program %+v after a thread ended, want the proven path %s", ev.Program, self)
	}
	key := execKey{Start: res.LeaderTicks, Tgid: uint32(res.PID)}
	var entry execEntry
	for deadline := time.Now().Add(5 * time.Second); ; {
		err := execMap.Lookup(key, &entry)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("the exec entry %+v of the client stays after it ended: %+v", key, entry)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// When the exec map is full, a new process gets no entry: its connects are
// "no exec record", unknown, and doctor counts it. The test fills the map
// with keys no process has, and keeps it full while the client runs.
func TestAFullExecMapLeavesANewProcessWithoutARecord(t *testing.T) {
	path, cg := testCgroup(t)
	sink, s := watch(t, path)
	execMap := newestMap(t, execMapName)
	var added []execKey
	t.Cleanup(func() {
		for _, k := range added {
			_ = execMap.Delete(k)
		}
	})
	fill := func() {
		for i := uint64(len(added)); ; i++ {
			k := execKey{Start: i, Tgid: ^uint32(0)} // no PID is this high
			if err := execMap.Update(k, execEntry{}, ebpf.UpdateNoExist); err != nil {
				return // full
			}
			added = append(added, k)
		}
	}
	fill()
	if len(added) == 0 {
		t.Fatal("the test added no entry")
	}
	stop := make(chan struct{})
	filled := make(chan struct{})
	go func() { // a process of the runner that ends frees an entry: take it at once
		defer close(filled)
		for {
			select {
			case <-stop:
				return
			default:
				fill()
			}
		}
	}()
	res := runClient(t, cg, clientSpec{mode: "connect"})
	close(stop)
	<-filled
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Why != sensor.WhyNoExecRecord || ev.Program.Path != "" {
			t.Fatalf("program %+v; want no exec record", ev.Program)
		}
	}
	c := checkNamed(t, s, "exec records")
	if c.Status != sensor.Fail || !strings.Contains(c.Message, "the exec map of 131072 processes, or its table of accounts, was full") {
		t.Fatalf("doctor: %+v", c)
	}
}

// One account past its share of the exec map cannot take the rest: its new
// process gets no entry, another account's still does, and doctor names
// the account. The test sets nobody's count to the share; nobody's own
// processes never reach 32,768 on the runner.
func TestAnAccountPastItsShareCannotTakeTheRest(t *testing.T) {
	path, cg := testCgroup(t)
	sink, s := watch(t, path)
	accounts := newestMap(t, execAccountsName)
	if err := accounts.Put(uint32(nobody), uint64(execShare)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accounts.Delete(uint32(nobody)) })
	_, bin := publicCopy(t)
	res := runClient(t, cg, clientSpec{bin: bin, mode: "connect", unprivileged: true})
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.UID != nobody || ev.Program.Why != sensor.WhyNoExecRecord {
			t.Fatalf("event of uid %d, program %+v; want nobody with no exec record", ev.UID, ev.Program)
		}
	}
	root := runClient(t, cg, clientSpec{mode: "connect"})
	for _, ev := range eventsOf(t, sink, root.PID, 3) {
		if ev.Program.Why != sensor.WhyProven {
			t.Fatalf("root's client: program %+v; want it proven", ev.Program)
		}
	}
	c := checkNamed(t, s, "exec records")
	if c.Status != sensor.Fail || !strings.Contains(c.Message, fmt.Sprintf("(last: account %d)", nobody)) {
		t.Fatalf("doctor: %+v", c)
	}
}

// A fake parent (end-to-end check 11): an unprivileged client shows its own
// binary at /usr/bin/true in a mount namespace of its own and runs a real
// host program from it. That program is proven; its parent is not, so a
// rule that allows the children of /usr/bin/true does not match through it.
func TestAFakeParentGetsNoPath(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	_, bin := publicCopy(t)
	res := runClient(t, cg, clientSpec{bin: bin, mode: "fakeparent", ns: unix.CLONE_NEWNS, unprivileged: true,
		env: []string{publicBinEnv + "=" + bin}})
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Why != sensor.WhyProven || ev.Program.Path != bin {
			t.Fatalf("program %+v; want the proven %s", ev.Program, bin)
		}
		if len(ev.Parents) == 0 {
			t.Fatalf("no parent: %+v", ev)
		}
		p := ev.Parents[0]
		if p.Process.PID != uint32(res.PPID) || p.Program.Path != "" || p.Program.Why != sensor.WhyNotOnHost ||
			p.Program.Shown != "/usr/bin/true" {
			t.Fatalf("parent %+v; want the fake /usr/bin/true, not on the host", p)
		}
		if ev.ParentsKnown {
			t.Fatalf("parents %+v known; the fake parent's own parent was forked outside the cgroup", ev.Parents)
		}
	}
}

// prctlMmMap is struct prctl_mm_map of the kernel's prctl interface.
type prctlMmMap struct {
	StartCode, EndCode, StartData, EndData, StartBrk, Brk, StartStack uint64
	ArgStart, ArgEnd, EnvStart, EnvEnd                                uint64
	Auxv                                                              uint64
	AuxvSize, ExeFD                                                   uint32
}

// rawIovec is struct iovec, with the address as a number.
type rawIovec struct{ base, len uintptr }

// swapPlan is what the child of connectAfterASwap needs, made before the
// fork: the child runs raw system calls only and allocates nothing.
type swapPlan struct {
	// For each mapping of the executable: its place and protection, and a
	// scratch mapping of the same size to copy it into.
	start, size, prot []uintptr
	local, remote     []rawIovec
	mm                prctlMmMap
	sa                unix.RawSockaddrInet4
	pipe              uintptr // written by the child: the grandchild's PID, then its /proc/self/exe
	report            [4 + 256]byte
	self              [16]byte // "/proc/self/exe\x00"
}

// planSwap reads the mappings of this process's executable and its memory
// layout, and maps a scratch mapping for each. to is the file the child
// points its executable at.
func planSwap(to *os.File, sa unix.RawSockaddrInet4, pipe int) (*swapPlan, func(), error) {
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return nil, nil, err
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return nil, nil, err
	}
	p := &swapPlan{sa: sa, pipe: uintptr(pipe)}
	copy(p.self[:], "/proc/self/exe")
	var scratch [][]byte
	unmap := func() {
		for _, b := range scratch {
			_ = unix.Munmap(b)
		}
	}
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != exe {
			continue
		}
		var lo, hi uint64
		if _, err := fmt.Sscanf(f[0], "%x-%x", &lo, &hi); err != nil {
			unmap()
			return nil, nil, err
		}
		prot := uintptr(0)
		for i, bit := range []uintptr{unix.PROT_READ, unix.PROT_WRITE, unix.PROT_EXEC} {
			if f[1][i] != '-' {
				prot |= bit
			}
		}
		b, err := unix.Mmap(-1, 0, int(hi-lo), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			unmap()
			return nil, nil, err
		}
		scratch = append(scratch, b)
		at := uintptr(unsafe.Pointer(&b[0]))
		p.start, p.size, p.prot = append(p.start, uintptr(lo)), append(p.size, uintptr(hi-lo)), append(p.prot, prot)
		p.local = append(p.local, rawIovec{at, uintptr(hi - lo)})
		p.remote = append(p.remote, rawIovec{uintptr(lo), uintptr(hi - lo)})
	}
	if len(p.start) == 0 {
		return nil, nil, fmt.Errorf("no mapping of %s", exe)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		unmap()
		return nil, nil, err
	}
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	// The fields of stat, by their number in proc(5); the state is field 3.
	for dst, field := range map[*uint64]int{&p.mm.StartCode: 26, &p.mm.EndCode: 27, &p.mm.StartStack: 28,
		&p.mm.StartData: 45, &p.mm.EndData: 46, &p.mm.StartBrk: 47,
		&p.mm.ArgStart: 48, &p.mm.ArgEnd: 49, &p.mm.EnvStart: 50, &p.mm.EnvEnd: 51} {
		if *dst, err = strconv.ParseUint(fields[field-3], 10, 64); err != nil {
			unmap()
			return nil, nil, err
		}
	}
	p.mm.Brk = p.mm.StartBrk
	p.mm.ExeFD = uint32(to.Fd())
	return p, unmap, nil
}

// swapAndConnect forks a child that moves every mapping of the executable
// to anonymous memory with the same bytes at the same place (the old
// executable must not be mapped for the swap), points its executable at
// the file of p.mm.ExeFD with prctl(PR_SET_MM, PR_SET_MM_MAP), as
// checkpoint and restore does, connects to p.sa, and forks a grandchild
// that connects too. The child is single-threaded, so nothing writes the
// data it moves. It runs raw system calls only, since the Go runtime does
// not run in a child forked this way. Its exit code names the step that
// failed.
//
//go:norace
//go:nosplit
func swapAndConnect(p *swapPlan) (pid uintptr, errno syscall.Errno) {
	r, _, e := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if e != 0 || r != 0 {
		return r, e
	}
	self, _, _ := syscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
	code := uintptr(0)
	for i := range p.start {
		if p.prot[i] != 0 {
			n, _, e := syscall.RawSyscall6(unix.SYS_PROCESS_VM_READV, self, uintptr(unsafe.Pointer(&p.local[i])), 1,
				uintptr(unsafe.Pointer(&p.remote[i])), 1, 0)
			if e != 0 || n != p.size[i] {
				code = 10
				break
			}
		}
		if _, _, e := syscall.RawSyscall(unix.SYS_MPROTECT, p.local[i].base, p.size[i], p.prot[i]); e != 0 {
			code = 11
			break
		}
		if _, _, e := syscall.RawSyscall6(unix.SYS_MREMAP, p.local[i].base, p.size[i], p.size[i],
			unix.MREMAP_MAYMOVE|unix.MREMAP_FIXED, p.start[i], 0); e != 0 {
			code = 12
			break
		}
	}
	if code == 0 {
		if _, _, e := syscall.RawSyscall6(unix.SYS_PRCTL, unix.PR_SET_MM, unix.PR_SET_MM_MAP,
			uintptr(unsafe.Pointer(&p.mm)), unsafe.Sizeof(p.mm), 0, 0); e != 0 {
			code = 13
		}
	}
	if code == 0 {
		code = rawConnect(&p.sa)
	}
	if code == 0 {
		g, _, e := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		switch {
		case e != 0:
			code = 14
		case g == 0:
			syscall.RawSyscall(unix.SYS_EXIT_GROUP, rawConnect(&p.sa), 0, 0)
		default:
			var status int32
			if _, _, e := syscall.RawSyscall6(unix.SYS_WAIT4, g, uintptr(unsafe.Pointer(&status)), 0, 0, 0, 0); e != 0 || status != 0 {
				code = 15
			}
			p.report[0], p.report[1], p.report[2], p.report[3] = byte(g), byte(g>>8), byte(g>>16), byte(g>>24)
		}
	}
	if code == 0 {
		cwd := int(unix.AT_FDCWD)
		n, _, e := syscall.RawSyscall6(unix.SYS_READLINKAT, uintptr(cwd), uintptr(unsafe.Pointer(&p.self[0])),
			uintptr(unsafe.Pointer(&p.report[4])), uintptr(len(p.report)-4), 0, 0)
		if e != 0 {
			code = 16
		} else if _, _, e := syscall.RawSyscall(unix.SYS_WRITE, p.pipe, uintptr(unsafe.Pointer(&p.report[0])), 4+n); e != 0 {
			code = 17
		}
	}
	syscall.RawSyscall(unix.SYS_EXIT_GROUP, code, 0, 0)
	return 0, 0
}

// rawConnect connects a new TCP socket to sa; 0 when it could.
//
//go:norace
//go:nosplit
func rawConnect(sa *unix.RawSockaddrInet4) uintptr {
	fd, _, e := syscall.RawSyscall(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0)
	if e != 0 {
		return 20
	}
	if _, _, e := syscall.RawSyscall(unix.SYS_CONNECT, fd, uintptr(unsafe.Pointer(sa)), unix.SizeofSockaddrInet4); e != 0 {
		return 21
	}
	syscall.RawSyscall(unix.SYS_CLOSE, fd, 0, 0)
	return 0
}

// swapTarget is the file the swapping child points its executable at: a
// host program, so /proc then shows a path that names that file on the
// host, and every later step of the proof would pass.
const swapTarget = "/usr/bin/true"

// connectAfterASwap connects as itself, then has a child swap its
// executable to swapTarget and connect, and a grandchild of that child
// connect. It says the child's and the grandchild's PIDs and what
// /proc/self/exe showed the child after the swap.
func connectAfterASwap() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	// /proc/sys/kernel/ns_last_pid exists only on a kernel built with
	// CONFIG_CHECKPOINT_RESTORE, the option that brings PR_SET_MM_MAP. On
	// such a kernel any error of the prctl below is a fault of the test.
	if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); errors.Is(err, os.ErrNotExist) {
		res.NoCheckpointRestore = true
		return json.NewEncoder(os.Stdout).Encode(res)
	} else if err != nil {
		return err
	}
	var size uint32
	if _, _, e := syscall.Syscall6(unix.SYS_PRCTL, unix.PR_SET_MM, unix.PR_SET_MM_MAP_SIZE, uintptr(unsafe.Pointer(&size)), 0, 0, 0); e != 0 {
		return fmt.Errorf("PR_SET_MM_MAP_SIZE on a kernel with CONFIG_CHECKPOINT_RESTORE: %w", e)
	}
	if uintptr(size) != unsafe.Sizeof(prctlMmMap{}) {
		return fmt.Errorf("struct prctl_mm_map is %d bytes, want %d", size, unsafe.Sizeof(prctlMmMap{}))
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	res.TCP4 = ln.Addr().(*net.TCPAddr).Port
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return fmt.Errorf("connect before the swap: %w", err)
	}
	_ = conn.Close()
	to, err := os.Open(swapTarget)
	if err != nil {
		return err
	}
	defer to.Close()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	r := os.NewFile(uintptr(fds[0]), "report")
	defer r.Close()
	sa := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: [4]byte{127, 0, 0, 1}}
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:], uint16(res.TCP4))
	plan, unmap, err := planSwap(to, sa, fds[1])
	if err != nil {
		_ = unix.Close(fds[1])
		return err
	}
	defer unmap()
	runtime.LockOSThread()
	pid, errno := swapAndConnect(plan)
	runtime.UnlockOSThread()
	_ = unix.Close(fds[1])
	if errno != 0 {
		return fmt.Errorf("fork: %w", errno)
	}
	var ws unix.WaitStatus
	if _, err := unix.Wait4(int(pid), &ws, 0, nil); err != nil {
		return err
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("the swapping child ended with %v (exit code %d)", ws, ws.ExitStatus())
	}
	report, err := io.ReadAll(r)
	if err != nil || len(report) < 5 {
		return fmt.Errorf("the child reported %q: %v", report, err)
	}
	res.Child, res.Grandchild = int(pid), int(binary.LittleEndian.Uint32(report))
	res.Shown = string(report[4:])
	return json.NewEncoder(os.Stdout).Encode(res)
}

// The executable swap of end-to-end check 11: an unprivileged client, root
// of its own user namespace, forks a child that points its executable at a
// host program with prctl(PR_SET_MM_MAP), as checkpoint and restore does.
// The client's own connect is proven, which shows the test reaches the
// connect. After the swap /proc shows the host program, a path every later
// step of the proof would pass, and the exec record makes the child's
// connect unknown. A grandchild it forks after the swap is caught the same
// way.
//
// On a kernel without CONFIG_CHECKPOINT_RESTORE no process can swap its
// executable, and the test skips and says so, unless
// ZOYYA_REQUIRE_CHECKPOINT_RESTORE is 1: the CI job on the runner sets it,
// so the swap is shown at least on the runner's kernel.
func TestAnExecutableSwapIsCaught(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	_, bin := publicCopy(t)
	res := runClient(t, cg, clientSpec{bin: bin, mode: "swap", unprivileged: true})
	if res.NoCheckpointRestore {
		const why = "this kernel has no CONFIG_CHECKPOINT_RESTORE (no /proc/sys/kernel/ns_last_pid): " +
			"prctl(PR_SET_MM_MAP) does not exist, so no process can swap its executable"
		if os.Getenv("ZOYYA_REQUIRE_CHECKPOINT_RESTORE") == "1" {
			t.Fatal(why + ", and this run requires the test")
		}
		t.Skip(why)
	}
	if p := eventsOf(t, sink, res.PID, 1)[0].Program; p.Why != sensor.WhyProven || p.Path != bin {
		t.Fatalf("before the swap: program %+v, want the proven %s", p, bin)
	}
	if res.Shown != swapTarget {
		t.Fatalf("after the swap /proc/self/exe shows %q, want %s", res.Shown, swapTarget)
	}
	for _, pid := range []int{res.Child, res.Grandchild} {
		ev := eventsOf(t, sink, pid, 1)[0]
		if p := ev.Program; p.Why != sensor.WhyExeChanged || p.Path != "" {
			t.Fatalf("pid %d after the swap: program %+v, want the executable changed", pid, p)
		}
		if got := ev.Program.Display(ev.Comm); !strings.HasPrefix(got, "unknown, executable changed") {
			t.Fatalf("pid %d: the row says %q", pid, got)
		}
	}
}

// liveClient is a client that runs until the test ends its stdin.
type liveClient struct {
	res   clientResult
	out   *bufio.Reader
	stdin io.WriteCloser
}

// startClient runs a client in the cgroup, as runClient does, and returns
// what it said first; it keeps running until the test ends.
func startClient(t *testing.T, cg *os.File, c clientSpec) *liveClient {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(withMode(c.mode), c.env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: unix.CLONE_NEWNET | c.ns}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("the client in mode %s: %v", c.mode, err)
		}
	})
	lc := &liveClient{out: bufio.NewReader(stdout), stdin: stdin}
	line, err := lc.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the client in mode %s said %q: %v", c.mode, line, err)
	}
	if err := json.Unmarshal(line, &lc.res); err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	return lc
}

// socketNamed is what the sensor holds of the socket with cookie.
func socketNamed(t *testing.T, s *Sensor, cookie uint64) (sensor.Socket, bool) {
	t.Helper()
	sock, ok, err := s.Socket(cookie)
	if err != nil {
		t.Fatalf("the socket %d: %v", cookie, err)
	}
	return sock, ok
}

// A send with an address on a UDP socket that is not connected is seen,
// over IPv4 and IPv6, with its sender proven, its socket and the socket's
// network namespace.
func TestASendCarriesItsSender(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	res := client(t, cg, "send", 0)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{fmt.Sprintf("127.0.0.1:%d", res.UDP4): true, fmt.Sprintf("::1:%d", res.UDP6): true}
	for _, ev := range eventsOf(t, sink, res.PID, len(want)) {
		key := fmt.Sprintf("%s:%d", ev.IP, ev.Port)
		if !want[key] || !ev.Send || ev.Protocol != 17 {
			t.Errorf("event %+v; want a UDP send to one of %v", ev, want)
		}
		delete(want, key)
		if ev.Program.Why != sensor.WhyProven || ev.Program.Path != self || ev.Cookie == 0 || ev.Netns == 0 {
			t.Errorf("event %+v, want the proven sender %s with its socket and namespace", ev, self)
		}
	}
}

// The kernel holds a TCP and a UDP socket from its creation, with the
// cookie of its network namespace, to its release, and nothing after.
func TestASocketIsKnownFromItsCreationToItsRelease(t *testing.T) {
	path, cg := testCgroup(t)
	_, s := watch(t, path)
	c := startClient(t, cg, clientSpec{mode: "socket"})
	for _, cookie := range []uint64{c.res.Cookie, c.res.TCPCookie} {
		sock, ok := socketNamed(t, s, cookie)
		if !ok || !sock.Created || sock.Connected || sock.Netns != c.res.Netns || sock.Cookie != cookie {
			t.Fatalf("socket %d: %+v, %v; want made in namespace %d, not connected", cookie, sock, ok, c.res.Netns)
		}
	}
	if _, err := io.WriteString(c.stdin, "close\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := c.out.ReadString('\n'); err != nil || line != "closed\n" {
		t.Fatalf("the client said %q: %v", line, err)
	}
	// sock_release runs in close(), before close returns.
	for _, cookie := range []uint64{c.res.Cookie, c.res.TCPCookie} {
		if sock, ok := socketNamed(t, s, cookie); ok {
			t.Fatalf("socket %d after its release: %+v", cookie, sock)
		}
	}
}

// A connected UDP socket keeps the last connect made on it, and the owner
// of that connect while the process runs the program it connected with.
func TestAConnectedUDPSocketKeepsItsLastConnect(t *testing.T) {
	path, cg := testCgroup(t)
	_, s := watch(t, path)
	c := startClient(t, cg, clientSpec{mode: "udpconnect"})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sock, ok := socketNamed(t, s, c.res.Cookie)
	if !ok || !sock.Created || !sock.Connected || sock.Netns != c.res.Netns {
		t.Fatalf("socket %+v, %v", sock, ok)
	}
	last := sock.Last
	if last.Port != 10 || last.IP.String() != "127.0.0.1" || last.Protocol != 17 || last.Process.PID != uint32(c.res.PID) ||
		last.Process.Start/sensor.TickNS != c.res.LeaderTicks || last.Netns != c.res.Netns {
		t.Fatalf("last connect %+v; want the second, to port 10, of pid %d", last, c.res.PID)
	}
	if last.Program.Why != sensor.WhyProven || last.Program.Path != self {
		t.Fatalf("program %+v, want the proven %s", last.Program, self)
	}
}

// End-to-end check 8's fifth way: a process connects a UDP socket, runs
// exec, and the program after the exec sends on it. The socket's last
// connect is the old program's, so the owner is unknown, never that
// program: the exec is newer than the connect. The exec runs the same file
// again, so only the time tells; the proof of the file alone would pass.
func TestAnExecAfterTheConnectMakesTheSocketsOwnerUnknown(t *testing.T) {
	path, cg := testCgroup(t)
	_, s := watch(t, path)
	c := startClient(t, cg, clientSpec{mode: "udpexec"})
	sock, ok := socketNamed(t, s, c.res.Cookie)
	if !ok || !sock.Connected {
		t.Fatalf("socket %+v, %v", sock, ok)
	}
	if sock.Last.Process.PID != uint32(c.res.PID) || sock.Last.Port != 9 {
		t.Fatalf("last connect %+v; want pid %d to port 9", sock.Last, c.res.PID)
	}
	if p := sock.Last.Program; p.Why != sensor.WhyExecSince || p.Path != "" {
		t.Fatalf("program %+v; want unknown: exec since the connect", p)
	}
}

// A proven program carries the SHA-256 of its file, once a worker has
// hashed it, and never another file's. The program runs from a tmpfs, a
// file system on the list.
func TestAProvenProgramCarriesItsHash(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	_, bin := publicCopy(t)
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	want := hex.EncodeToString(sum[:])
	for try := 0; ; try++ {
		res := runClient(t, cg, clientSpec{bin: bin, mode: "send"})
		evs := eventsOf(t, sink, res.PID, 2)
		for _, ev := range evs {
			if ev.Program.Path != bin || ev.Program.Hash != "" && ev.Program.Hash != want {
				t.Fatalf("program %+v; want %s with no hash or %s", ev.Program, bin, want)
			}
		}
		if evs[1].Program.Hash == want {
			return
		}
		if try == 50 {
			t.Fatalf("no hash after %d clients", try+1)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// gatedSink holds every event until gate is closed, then hands them to out:
// a reader that is stuck for a while.
type gatedSink struct {
	gate chan struct{}
	out  chanSink
}

func (g gatedSink) Observe(ev sensor.Event) {
	<-g.gate
	g.out.Observe(ev)
}

// A flood of UDP sends, while zoyyad reads nothing, fills only half the
// ring: the sends past it are skipped and counted, and the fork and exec
// records of a child started after the flood still find room. So no
// process record is lost: the child's connect, read later, has its parent
// from its fork record, proven from the parent's exec, not forgotten (a
// lost exec or fork record makes every parent "record lost"). The child's
// own program is not asked for: it ended before the reader got its
// records, so /proc has nothing left to prove it from.
func TestASendFloodLosesNoProcessRecord(t *testing.T) {
	path, cg := testCgroup(t)
	sink := gatedSink{gate: make(chan struct{}), out: make(chanSink, floodConnects)}
	s := runSensor(t, path, sink)
	opened := false
	t.Cleanup(func() { // runs before the sensor is stopped
		if !opened {
			close(sink.gate)
		}
	})
	res := runClient(t, cg, clientSpec{mode: "sendflood"})
	if c := checkNamed(t, s, "skipped send records"); c.Status != sensor.OK || c.Fix != "" ||
		!strings.Contains(c.Message, "UDP send(s) since zoyyad started are not in the log") {
		t.Fatalf("after %d sends into a ring nobody read: %+v; want sends skipped, shown, not a fault", res.Connects, c)
	}
	for _, name := range []string{"lost process records", "lost records"} {
		if c := checkNamed(t, s, name); c.Status != sensor.OK {
			t.Fatalf("%+v; want none lost", c)
		}
	}
	close(sink.gate)
	opened = true
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ev := eventsOf(t, sink.out, res.Child, 1)[0]
	if len(ev.Parents) == 0 {
		t.Fatalf("the child's event %+v; want its parent from its fork record", ev)
	}
	if p := ev.Parents[0]; p.Process.PID != uint32(res.PID) || p.Program.Why != sensor.WhyProven || p.Program.Path != self {
		t.Fatalf("the child's parent %+v; want the proven flood process %d", p, res.PID)
	}
}
