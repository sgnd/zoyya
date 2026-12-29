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
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/net/dns/dnsmessage"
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
	// Mode dns: the ports of its connects to the address of a matched
	// answer, of a forged answer, and of an answer in another network
	// namespace.
	Real, Forged, Elsewhere string
	// Mode dnsflood: the address the flooding child connected to after its
	// flood.
	Flooded string
	// Missing is the kernel feature (or tool) the client could not use, and
	// what it got instead; the test then skips, or fails where the run
	// requires the feature. NoL2TP is the same for the L2TP tunnel of mode
	// tunnels, which has a part of its own.
	Missing, NoL2TP string
	// Modes failprobe, failloop and standingprobe: for each kind of flow, "ok" or why it
	// failed ("EPERM" when a hook denied it); the flows mode failloop
	// tried, and the ones that failed.
	Probe         map[string]string
	Tries, Failed int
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
	case "varlinkserver":
		return varlinkServer()
	case "varlinkclient":
		return varlinkClient()
	case "flood":
		return flood()
	case "udpflood":
		return udpFlood()
	case "nssend":
		return nsSend()
	case "thread":
		return connectFromALaterThread()
	case "locality":
		return localityHelper()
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
	case "failprobe":
		return failProbe()
	case "failloop":
		return failLoop(os.Getenv("ZOYYA_SENSOR_TEST_DIR"))
	case "standingprobe":
		return standingProbe()
	case "pingprobe":
		return pingOnlyProbe()
	case "socket":
		return socketClient()
	case "udpconnect":
		return udpConnectClient()
	case "addrsort":
		return addressSortClient()
	case "udpexec":
		return udpConnectThenExec()
	case "udpsend":
		return udpSendAfterExec()
	case "sendflood":
		return sendFloodThenFork()
	case "connecttwice":
		return connectTwice()
	case "twin":
		// Show the file named by twinEnv at the path named by shownEnv in a
		// mount namespace of its own, and run it from there.
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return err
		}
		shown := os.Getenv(shownEnv)
		if err := unix.Mount(os.Getenv(twinEnv), shown, "", unix.MS_BIND, ""); err != nil {
			return err
		}
		return syscall.Exec(shown, []string{shown}, asClient())
	case "mptcp":
		return mptcpClient()
	case "smc":
		return smcClient()
	case "rds":
		return rdsClient()
	case "tunnels":
		return tunnelsClient()
	case "dns":
		return dnsClient()
	case "dnsflood":
		return dnsFloodClient()
	case "dnsfloodchild":
		return dnsFloodChild()
	case "hostns":
		return hostNetnsFromTwoThreads()
	case "queueflows":
		return queueFlows()
	case "strictqueue":
		return strictQueueHelper()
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
	return runSensorWith(t, New(Options{Cgroup: cgroup}), sink)
}

// runSensorWith runs s with sink until the test ends, and returns once its
// programs are attached.
func runSensorWith(t *testing.T, s *Sensor, sink sensor.Sink) *Sensor {
	t.Helper()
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
// the client's exec record comes before the flood. The time of the last
// loss is in the clock of CLOCK_BOOTTIME: between a read of it before the
// flood and one after.
func TestRecordsLostOnAFullRingAreCounted(t *testing.T) {
	path, cg := testCgroup(t)
	held := make(heldSink)
	s := runSensor(t, path, held)
	t.Cleanup(func() { close(held) }) // runs before the sensor is stopped
	if c := checkNamed(t, s, "lost records"); c.Status != sensor.OK {
		t.Fatalf("before any connect: %+v", c)
	}
	if at, err := s.LastLoss(); err != nil || at != 0 {
		t.Fatalf("a loss at %d before any connect: %v", at, err)
	}
	before := bootNow(t)
	res := client(t, cg, "flood", 0)
	after := bootNow(t)
	if at, err := s.LastLoss(); err != nil || at < before || at > after {
		t.Fatalf("the last loss at %d, want between %d and %d (CLOCK_BOOTTIME): %v", at, before, after, err)
	}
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
func publicCopy(t *testing.T) (dir, bin string) {
	t.Helper()
	dir = tmpfsDir(t)
	bin = filepath.Join(dir, "client")
	copySelf(t, bin)
	return dir, bin
}

// tmpfsDir is a folder every account may enter, on a tmpfs the test mounts
// and unmounts. In the VM of the kernel matrix the temporary folder is on an
// overlayfs whose layers are on different file systems, where stat and the
// kernel's record of an executable name different devices and inodes, so a
// program there is never proven.
func tmpfsDir(t *testing.T) string {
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
	return dir
}

// copySelf copies the test binary to dst, a new file every account may run.
func copySelf(t *testing.T, dst string) {
	t.Helper()
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, self); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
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
// executable, and the test skips and says so, unless the run requires the
// feature checkpoint_restore (requiredFeatures): the CI job on the runner
// does, so the swap is shown at least on the runner's kernel.
func TestAnExecutableSwapIsCaught(t *testing.T) {
	path, cg := testCgroup(t)
	sink := startSensor(t, path)
	_, bin := publicCopy(t)
	res := runClient(t, cg, clientSpec{bin: bin, mode: "swap", unprivileged: true})
	if res.NoCheckpointRestore {
		skipWithout(t, "checkpoint_restore", "this kernel has no CONFIG_CHECKPOINT_RESTORE (no /proc/sys/kernel/ns_last_pid): "+
			"prctl(PR_SET_MM_MAP) does not exist, so no process can swap its executable")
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
// records, so /proc has nothing left to prove it from. A skipped send
// stamps the time of the last loss, as a lost record does.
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
	if at, err := s.LastLoss(); err != nil || at != 0 {
		t.Fatalf("a loss at %d before the flood: %v", at, err)
	}
	before := bootNow(t)
	res := runClient(t, cg, clientSpec{mode: "sendflood"})
	after := bootNow(t)
	// No connect record is lost here (checked below), so the time is the
	// last send left off the ring.
	if at, err := s.LastLoss(); err != nil || at < before || at > after {
		t.Fatalf("the last skipped send at %d, want between %d and %d (CLOCK_BOOTTIME): %v", at, before, after, err)
	}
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

// bootNow is CLOCK_BOOTTIME in ns.
func bootNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// featuresEnv lists, separated by commas, the kernel features a run
// requires: a test that needs one of them fails where it would skip. The CI
// job on the runner sets it, so those tests are shown at least there.
const featuresEnv = "ZOYYA_REQUIRE_FEATURES"

// skipWithout skips the test for lack of feature, saying why, unless the
// run requires the feature: then it fails.
func skipWithout(t *testing.T, feature, why string) {
	t.Helper()
	for f := range strings.SplitSeq(os.Getenv(featuresEnv), ",") {
		if strings.TrimSpace(f) == feature {
			t.Fatalf("%s: %s, and this run requires it", feature, why)
		}
	}
	t.Skipf("no %s: %s", feature, why)
}

// tool is the path of a program the tests run, looked up in PATH and then
// in the folders of the system's own tools (sudo and the VM may leave them
// out of PATH); "" when it is nowhere.
func tool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		if p := filepath.Join(dir, name); unix.Access(p, unix.X_OK) == nil {
			return p
		}
	}
	return ""
}

// run runs a program the test needs and fails the test when it fails.
func run(t *testing.T, name string, args ...string) {
	t.Helper()
	p := tool(name)
	if p == "" {
		t.Fatalf("no %s", name)
	}
	if out, err := exec.Command(p, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

// loopFS makes a file system of type fstype with mkfs (a program and its
// flags) in an image on a tmpfs, mounts it through a loop device, and
// returns where. It skips for lack of feature when the program, the loop
// device or the kernel's file system is missing.
func loopFS(t *testing.T, feature, fstype string, mkfs ...string) string {
	t.Helper()
	dir := tmpfsDir(t)
	img, mnt := filepath.Join(dir, "fs.img"), filepath.Join(dir, "mnt")
	f, err := os.Create(img)
	if err != nil {
		t.Fatal(err)
	}
	// 512 MiB, sparse: tmpfs holds only what mkfs writes. mkfs.xfs refuses
	// less than 300 MiB.
	err = errors.Join(f.Truncate(512<<20), f.Close())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	p := tool(mkfs[0])
	if p == "" {
		skipWithout(t, feature, "no "+mkfs[0]+" on this system")
	}
	if out, err := exec.Command(p, append(mkfs[1:], img)...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", mkfs, err, out)
	}
	mount := tool("mount")
	if mount == "" {
		skipWithout(t, feature, "no mount on this system")
	}
	if out, err := exec.Command(mount, "-o", "loop", "-t", fstype, img, mnt).CombinedOutput(); err != nil {
		skipWithout(t, feature, fmt.Sprintf("the kernel cannot mount %s from a loop device: %v: %s", fstype, err, bytes.TrimSpace(out)))
	}
	t.Cleanup(func() { // runs before the tmpfs is unmounted; util-linux frees the loop device
		if err := unix.Unmount(mnt, 0); err != nil {
			t.Errorf("unmounting %s: %v", mnt, err)
		}
	})
	return mnt
}

// shownEnv and twinEnv name, for the helper twin, the path to show and the
// file to show there.
const (
	shownEnv = "ZOYYA_SENSOR_TEST_SHOWN"
	twinEnv  = "ZOYYA_SENSOR_TEST_TWIN"
)

// On btrfs each subvolume numbers its inodes from the same start, and stat
// gives each subvolume a device of its own. A program in a subvolume is
// proven, and doctor's btrfs line says so; a file of another subvolume with
// the same inode number, shown at the first one's path from a mount
// namespace of its own, is not: the kernel records the subvolume's device,
// not the file system's, so the host lookup finds another file. With the
// file system's device both would pass.
func TestAProgramOnBtrfsIsProvenAndASubvolumeTwinIsNot(t *testing.T) {
	mnt := loopFS(t, "btrfs", "btrfs", "mkfs.btrfs", "-q", "-f")
	if tool("btrfs") == "" {
		skipWithout(t, "btrfs", "no btrfs program on this system")
	}
	binA, binB := filepath.Join(mnt, "a", "client"), filepath.Join(mnt, "b", "client")
	for _, bin := range []string{binA, binB} {
		run(t, "btrfs", "subvolume", "create", filepath.Dir(bin))
		copySelf(t, bin) // the first file of its subvolume, so the same inode number in both
	}
	var a, b unix.Stat_t
	if err := errors.Join(unix.Stat(binA, &a), unix.Stat(binB, &b)); err != nil {
		t.Fatal(err)
	}
	if a.Ino != b.Ino || a.Dev == b.Dev {
		t.Fatalf("the copies are inode %d on device %#x and inode %d on device %#x; want one inode number on two devices",
			a.Ino, a.Dev, b.Ino, b.Dev)
	}
	path, cg := testCgroup(t)
	sink, s := watch(t, path)
	res := runClient(t, cg, clientSpec{bin: binA, mode: "connect"})
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Why != sensor.WhyProven || ev.Program.Path != binA {
			t.Fatalf("program %+v; want the proven %s", ev.Program, binA)
		}
	}
	if c := checkNamed(t, s, "btrfs"); c.Status != sensor.OK || !strings.Contains(c.Message, "programs on btrfs are proven") {
		t.Fatalf("doctor's btrfs line %+v; want programs on btrfs proven", c)
	}
	res = runClient(t, cg, clientSpec{mode: "twin", ns: unix.CLONE_NEWNS, env: []string{shownEnv + "=" + binA, twinEnv + "=" + binB}})
	for _, ev := range eventsOf(t, sink, res.PID, 3) {
		if ev.Program.Why != sensor.WhyNotOnHost || ev.Program.Path != "" {
			t.Fatalf("the twin's program %+v; want the first step passed and the host lookup failed", ev.Program)
		}
	}
}

// connectTwice connects over TCP on IPv4, says what it did, waits for a
// line from the test, connects again, says "done", and waits for the end
// of stdin.
func connectTwice() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	dial := func() error {
		conn, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			return fmt.Errorf("connect over tcp4: %w", err)
		}
		return conn.Close()
	}
	if err := dial(); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), TCP4: ln.Addr().(*net.TCPAddr).Port}); err != nil {
		return err
	}
	in := bufio.NewReader(os.Stdin)
	waitForTheTest(in)
	if err := dial(); err != nil {
		return err
	}
	fmt.Println("done")
	waitForTheTest(in)
	return nil
}

// A program whose file a package upgrade replaces while it runs keeps the
// path it was proven at, where the file system keeps birth times: here the
// test puts a new file at the path by rename, with a hard link to the old
// one as dpkg keeps it, and the program connects again. Where the file
// system keeps no birth time (ext4 with 128-byte inodes), the program is
// unknown after the upgrade, and doctor counts it.
func TestAReplacedExecutableKeepsItsProvenPath(t *testing.T) {
	for _, fs := range []struct {
		name, feature string
		dir           func(t *testing.T) string
		birth         bool
	}{
		{"tmpfs", "tmpfs_birth_time", tmpfsDir, true},
		{"ext4", "ext4", func(t *testing.T) string { return loopFS(t, "ext4", "ext4", "mkfs.ext4", "-q", "-F", "-I", "256") }, true},
		{"ext4 without birth times", "ext4", func(t *testing.T) string {
			return loopFS(t, "ext4", "ext4", "mkfs.ext4", "-q", "-F", "-I", "128")
		}, false},
		{"btrfs", "btrfs", func(t *testing.T) string { return loopFS(t, "btrfs", "btrfs", "mkfs.btrfs", "-q", "-f") }, true},
		{"xfs", "xfs", func(t *testing.T) string { return loopFS(t, "xfs", "xfs", "mkfs.xfs", "-q", "-f") }, true},
	} {
		t.Run(fs.name, func(t *testing.T) {
			bin := filepath.Join(fs.dir(t), "client")
			copySelf(t, bin)
			var stx unix.Statx_t
			if err := unix.Statx(unix.AT_FDCWD, bin, 0, unix.STATX_BTIME, &stx); err != nil {
				t.Fatal(err)
			}
			if hasBirth := stx.Mask&unix.STATX_BTIME != 0; hasBirth != fs.birth {
				if fs.birth {
					skipWithout(t, fs.feature, fs.name+" keeps no birth time on this kernel")
				}
				t.Fatalf("%s keeps a birth time; the case wants a file system without one", fs.name)
			}
			path, cg := testCgroup(t)
			sink, s := watch(t, path)
			c := startClient(t, cg, clientSpec{bin: bin, mode: "connecttwice"})
			if p := eventsOf(t, sink, c.res.PID, 1)[0].Program; p.Why != sensor.WhyProven || p.Path != bin {
				t.Fatalf("before the upgrade: program %+v, want the proven %s", p, bin)
			}
			copySelf(t, bin+".new")
			if err := errors.Join(os.Link(bin, bin+".dpkg-old"), os.Rename(bin+".new", bin)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(c.stdin, "again\n"); err != nil {
				t.Fatal(err)
			}
			if line, err := c.out.ReadString('\n'); err != nil || line != "done\n" {
				t.Fatalf("the client said %q: %v", line, err)
			}
			p := eventsOf(t, sink, c.res.PID, 1)[0].Program
			if fs.birth {
				if p.Why != sensor.WhyProven || p.Path != bin || p.Shown != bin+" (deleted)" {
					t.Fatalf("after the upgrade: program %+v, want %s proven, shown as deleted", p, bin)
				}
				return
			}
			if p.Why != sensor.WhyNotOnHost || p.Path != "" {
				t.Fatalf("after the upgrade: program %+v, want unknown", p)
			}
			if line := checkNamed(t, s, "replaced programs"); !strings.Contains(line.Message, "1 time(s) because its file system keeps no birth time") {
				t.Fatalf("doctor %+v; want the program counted", line)
			}
		})
	}
}

// eventWhere is the first event of the sink that ok takes, within timeout.
func eventWhere(t *testing.T, sink chanSink, timeout time.Duration, what string, ok func(sensor.Event) bool) sensor.Event {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev := <-sink:
			if ok(ev) {
				return ev
			}
		case <-deadline:
			t.Fatalf("no event of %s within %v", what, timeout)
		}
	}
}

// missing names a feature the client could not use: err from socket() says
// the kernel lacks it.
func missing(feature string, err error) error {
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Missing: feature + ": " + err.Error()})
}

// ipprotoMPTCP is IPPROTO_MPTCP of the kernel's socket interface.
const ipprotoMPTCP = 262

// mptcpClient opens an MPTCP socket, says its cookie, and connects it to a
// plain TCP listener of its own, which makes MPTCP fall back to TCP after
// the first subflow's handshake.
func mptcpClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, ipprotoMPTCP)
	if err != nil {
		return missing("MPTCP", err)
	}
	defer unix.Close(fd)
	return connectKernelSocket(fd)
}

// smcClient connects an SMC socket to a plain TCP listener of its own: the
// kernel connects SMC's own TCP socket for it, then falls back to TCP.
func smcClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_SMC, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return missing("SMC", err)
	}
	defer unix.Close(fd)
	return connectKernelSocket(fd)
}

// connectKernelSocket connects fd to a TCP listener on 127.0.0.1 and says
// the port, fd's cookie and its PID.
func connectKernelSocket(fd int) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	res := clientResult{PID: os.Getpid(), TCP4: ln.Addr().(*net.TCPAddr).Port}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: res.TCP4, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	// After the connect: SO_COOKIE makes the cookie when the socket has
	// none, so read before, it would fill the record's cookie itself. Read
	// after, it equals the record's only when sock_create made it.
	if res.Cookie, _, err = cookieOf(fd); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

// MPTCP and SMC open their TCP sockets as the kernel's (sock_create_kern)
// and connect them in the task of the program that asked. The record names
// that program, proven, says the socket is the kernel's and that no kernel
// thread ran the hook, and for MPTCP carries the cookie of the program's
// MPTCP socket. Each case skips only when the kernel lacks the protocol.
func TestTheKernelsTCPSocketsCarryTheirProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ mode, feature string }{{"mptcp", "mptcp"}, {"smc", "smc"}} {
		t.Run(tt.mode, func(t *testing.T) {
			path, cg := testCgroup(t)
			sink := startSensor(t, path)
			res := runClient(t, cg, clientSpec{mode: tt.mode})
			if res.Missing != "" {
				skipWithout(t, tt.feature, res.Missing)
			}
			ev := eventWhere(t, sink, 5*time.Second, "the kernel's socket of pid "+strconv.Itoa(res.PID), func(ev sensor.Event) bool {
				return ev.Process.PID == uint32(res.PID) && ev.KernelSocket
			})
			if ev.KernelThread || ev.Program.Why != sensor.WhyProven || ev.Program.Path != self || ev.Port != uint16(res.TCP4) {
				t.Fatalf("event %+v; want %s proven, connecting to port %d in its own task", ev, self, res.TCP4)
			}
			if wantMPTCP := tt.mode == "mptcp"; ev.MPTCP != wantMPTCP || wantMPTCP && ev.MPTCPCookie != res.Cookie {
				t.Fatalf("event %+v; want MPTCP %v with the MPTCP socket's cookie %d", ev, wantMPTCP, res.Cookie)
			}
		})
	}
}

// RDS's constants, from the kernel's RDS interface.
const (
	solRDS         = 276
	soRDSTransport = 8
	rdsTransTCP    = 2
	rdsTCPPort     = 16385
)

// rdsClient sends one RDS message over TCP from 127.0.0.1 to 192.0.2.1, an
// address of no host: a kernel worker connects RDS's own TCP socket for it.
func rdsClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_RDS, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return missing("RDS", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, solRDS, soRDSTransport, rdsTransTCP); err != nil {
		return missing("RDS over TCP", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 4000, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return missing("RDS over TCP", err)
	}
	// The send queues the message; the worker's connect fails later for
	// lack of a route, after the hook ran.
	_ = unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Port: 4000, Addr: [4]byte{192, 0, 2, 1}})
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid()})
}

// rootCgroupEnv allows a test to attach the programs to the root cgroup.
// Only CI sets it, on the runner and in the VM of the kernel matrix: both
// are thrown away after the job. A machine that is kept never sets it.
const rootCgroupEnv = "ZOYYA_SENSOR_TEST_ROOT_CGROUP"

// RDS connects its TCP socket from a kernel worker, for any program: the
// record says a kernel thread ran the hook on the kernel's socket, to RDS's
// port, and no program is proven. The worker is in the root cgroup, so the
// programs must be attached there, which a test does only where CI allows
// it (rootCgroupEnv). It is the one test that shows the kernel-thread flag
// on a real hook.
func TestAnRDSConnectIsAKernelThreads(t *testing.T) {
	if os.Getenv(rootCgroupEnv) != "1" {
		t.Skip("the RDS connect runs in a kernel worker of the root cgroup, and only a machine CI throws away " +
			"lets a test attach there (" + rootCgroupEnv + ")")
	}
	_, cg := testCgroup(t)
	sink := startSensor(t, rootCgroup)
	res := runClient(t, cg, clientSpec{mode: "rds"})
	if res.Missing != "" {
		skipWithout(t, "rds", res.Missing)
	}
	ev := eventWhere(t, sink, 10*time.Second, "RDS's connect", func(ev sensor.Event) bool {
		return ev.Port == rdsTCPPort && ev.IP.String() == "192.0.2.1"
	})
	if !ev.KernelThread || !ev.KernelSocket || ev.MPTCP || ev.Program.Why == sensor.WhyProven {
		t.Fatalf("event %+v; want a kernel thread on the kernel's socket, no program proven", ev)
	}
}

// tunnelsClient sets up in its network namespace a VXLAN interface, whose
// socket sends below every hook, and an L2TP tunnel over UDP, whose socket
// the kernel connects in this task, so the connect hook sees it. It says
// what it could not set up, and waits for the end of stdin.
func tunnelsClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	ip := tool("ip")
	if ip == "" {
		res.Missing, res.NoL2TP = "no ip program", "no ip program"
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	sh := func(args ...string) string {
		if out, err := exec.Command(ip, args...).CombinedOutput(); err != nil {
			return fmt.Sprintf("ip %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
		return ""
	}
	if res.Missing = sh("link", "add", "zvx0", "type", "vxlan", "id", "42", "dstport", "4789"); res.Missing == "" {
		res.Missing = sh("link", "set", "zvx0", "up")
	}
	res.NoL2TP = sh("l2tp", "add", "tunnel", "tunnel_id", "1", "peer_tunnel_id", "1", "encap", "udp",
		"local", "127.0.0.1", "remote", "127.0.0.1", "udp_sport", "5000", "udp_dport", "5001")
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	waitForTheTest(bufio.NewReader(os.Stdin))
	return nil
}

// kernelUDPIn runs the iterator in the network namespace of pid, on a
// thread that joins it and is never used again, and returns what it wrote
// and the set of the kernel's own sockets.
func kernelUDPIn(t *testing.T, s *Sensor, pid int) ([]kernelUDP, sensor.KernelSockets) {
	t.Helper()
	type result struct {
		socks []kernelUDP
		ks    sensor.KernelSockets
		err   error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		var r result
		defer func() { done <- r }()
		ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
		if err != nil {
			r.err = err
			return
		}
		defer ns.Close()
		if r.err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); r.err != nil {
			return
		}
		raw, full, err := s.kernelUDP()
		if err != nil {
			r.err = err
			return
		}
		if r.socks, r.err = decodeKernelUDP(raw); r.err == nil {
			r.ks, r.err = kernelSockets(raw, full)
		}
	}()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	return r.socks, r.ks
}

// The encapsulation types of the tunnels' sockets.
const (
	udpEncapVXLAN = 1
	udpEncapL2TP  = 3
)

// The iterator lists the kernel's UDP sockets of a network namespace. A
// VXLAN socket, which no hook sees, is in the set of the kernel's own; an
// L2TP socket, which the kernel connected in the client's task, is marked
// and not in the set. On a kernel without the marks there is no set at all.
func TestTheKernelsUDPSocketsAreListed(t *testing.T) {
	path, cg := testCgroup(t)
	_, s := watch(t, path)
	if c := checkNamed(t, s, "kernel sockets"); c.Status != sensor.OK {
		if !strings.Contains(c.Message, errNoMarks.Error()) {
			t.Fatalf("%+v", c)
		}
		if ks, err := s.KernelSockets(); !errors.Is(err, errNoIterator) || len(ks.Cookies) != 0 {
			t.Fatalf("without marks: %+v, %v; want no set", ks, err)
		}
		skipWithout(t, "kernel_sockets", c.Message)
	}
	c := startClient(t, cg, clientSpec{mode: "tunnels"})
	if c.res.Missing != "" {
		skipWithout(t, "vxlan", c.res.Missing)
	}
	socks, ks := kernelUDPIn(t, s, c.res.PID)
	vxlan := 0
	for _, k := range socks {
		if k.Encap == udpEncapVXLAN {
			vxlan++
			if k.Flags != 0 || !slices.Contains(ks.Cookies, k.Cookie) {
				t.Errorf("VXLAN socket %+v; want unmarked, in the set %v", k, ks.Cookies)
			}
		}
	}
	if vxlan == 0 || ks.Full {
		t.Fatalf("sockets %+v, set %+v; want the VXLAN socket listed and the unmarked hash not full", socks, ks)
	}
	t.Run("a socket a hook saw", func(t *testing.T) {
		if c.res.NoL2TP != "" {
			skipWithout(t, "l2tp", c.res.NoL2TP)
		}
		l2tp := 0
		for _, k := range socks {
			if k.Encap == udpEncapL2TP {
				l2tp++
				if k.Flags&kudpMarked == 0 || slices.Contains(ks.Cookies, k.Cookie) {
					t.Errorf("L2TP socket %+v; want marked, not in the set %v", k, ks.Cookies)
				}
			}
		}
		if l2tp != 1 {
			t.Fatalf("%d L2TP sockets in %+v, want 1", l2tp, socks)
		}
	})
}

// The test resolver of mode dns, in the client's network namespace, which
// the test takes as the host's, and the forger beside it.
const (
	testResolver = "127.0.0.53:53"
	testForger   = "127.0.0.2:53"
)

// dnsMessage builds a query for name, or an answer that gives it ip.
func dnsMessage(id uint16, name, ip string) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: ip != ""})
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if ip != "" {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, err
		}
		if err := b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: a.As4()}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// ask sends a query for name to the test resolver from a socket made now,
// connected to the resolver or not, lets answer (when given) send an
// answer to that socket, takes the first answer, and connects a UDP socket
// to the answer's address, port 443.
func ask(id uint16, name string, connected bool, answer func(from net.Addr) error) (string, error) {
	q, err := dnsMessage(id, name, "")
	if err != nil {
		return "", err
	}
	var pc net.PacketConn
	if connected {
		c, err := net.Dial("udp4", testResolver)
		if err != nil {
			return "", err
		}
		pc = c.(*net.UDPConn)
		if _, err := c.Write(q); err != nil {
			return "", err
		}
	} else {
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			return "", err
		}
		to, _ := net.ResolveUDPAddr("udp4", testResolver)
		if _, err := pc.WriteTo(q, to); err != nil {
			return "", err
		}
	}
	defer pc.Close()
	if answer != nil {
		if err := answer(pc.LocalAddr()); err != nil {
			return "", err
		}
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return "", fmt.Errorf("no answer to %s: %w", name, err)
	}
	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		return "", err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return "", err
	}
	if _, err := p.AnswerHeader(); err != nil {
		return "", err
	}
	a, err := p.AResource()
	if err != nil {
		return "", err
	}
	ip := netip.AddrFrom4(a.A).String()
	conn, err := net.Dial("udp4", net.JoinHostPort(ip, "443"))
	if err != nil {
		return "", err
	}
	_ = conn.Close()
	return ip, nil
}

// serveDNS answers on pc each query whose name is in table, with its
// address, until pc closes.
func serveDNS(pc net.PacketConn, table map[string]string) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		ip, ok := table[q.Name.String()]
		if !ok {
			continue
		}
		if a, err := dnsMessage(h.ID, q.Name.String(), ip); err == nil {
			_, _ = pc.WriteTo(a, from)
		}
	}
}

// dnsClient, in its new network namespace, starts the test resolver, says
// the cookie of its namespace, and waits for the test. Then: it asks the
// resolver for allowed.example over a connected socket and connects to the
// answer's address (127.0.0.10); it asks for forged.example from a socket
// that is not connected, takes the forger's answer (127.0.0.11) and
// connects to it; and on a thread in another network namespace it asks a
// resolver of that namespace for elsewhere.example, then connects to the
// answer's address (127.0.0.12) from its own namespace. It says what it
// did, and waits for the end of stdin.
func dnsClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	resolver, err := net.ListenPacket("udp4", testResolver)
	if err != nil {
		return err
	}
	defer resolver.Close()
	go serveDNS(resolver, map[string]string{"allowed.example.": "127.0.0.10"})
	forger, err := net.ListenPacket("udp4", testForger)
	if err != nil {
		return err
	}
	defer forger.Close()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	_, res.Netns, err = cookieOf(fd)
	_ = unix.Close(fd)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	in := bufio.NewReader(os.Stdin)
	waitForTheTest(in)
	if res.Real, err = ask(11, "allowed.example.", true, nil); err != nil {
		return err
	}
	if res.Forged, err = ask(12, "forged.example.", false, func(to net.Addr) error {
		a, err := dnsMessage(12, "forged.example.", "127.0.0.11")
		if err == nil {
			_, err = forger.WriteTo(a, to)
		}
		return err
	}); err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		// The thread stays locked to its new namespace and ends with this
		// goroutine.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errc <- err
			return
		}
		if err := loopbackUp(); err != nil {
			errc <- err
			return
		}
		own, err := net.ListenPacket("udp4", testResolver)
		if err != nil {
			errc <- err
			return
		}
		defer own.Close()
		go serveDNS(own, map[string]string{"elsewhere.example.": "127.0.0.12"})
		q, err := dnsMessage(13, "elsewhere.example.", "")
		if err != nil {
			errc <- err
			return
		}
		c, err := net.Dial("udp4", testResolver)
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		if _, err := c.Write(q); err != nil {
			errc <- err
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1500))
		errc <- err
	}()
	if err := <-errc; err != nil {
		return fmt.Errorf("the answer in the other namespace: %w", err)
	}
	conn, err := net.Dial("udp4", "127.0.0.12:443")
	if err != nil {
		return err
	}
	_ = conn.Close()
	res.Elsewhere = "127.0.0.12"
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	waitForTheTest(in)
	return nil
}

// Check 12's evidence, as this step can show it: an answer gives a host
// name only when its socket lives in the host network namespace, it comes
// from a configured resolver and it matches the query on that socket. The
// client's connect to the address of the matched answer carries the name
// as the client's own; the connect to a forger's address and the one to
// an address answered in another network namespace carry none; and doctor
// counts both answers that gave none, by why. Every connect succeeds.
func TestHostNamesComeOnlyFromEvidence(t *testing.T) {
	path, cg := testCgroup(t)
	c := startClient(t, cg, clientSpec{mode: "dns"})
	sink := make(chanSink, 256)
	s := runSensorWith(t, New(Options{Cgroup: path, Netns: c.res.Netns,
		Resolvers: []netip.Addr{netip.MustParseAddrPort(testResolver).Addr()}}), sink)
	if _, err := io.WriteString(c.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	line, err := c.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	var res clientResult
	if err := json.Unmarshal(line, &res); err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	if res.Real != "127.0.0.10" || res.Forged != "127.0.0.11" || res.Elsewhere != "127.0.0.12" {
		t.Fatalf("the client did %+v", res)
	}
	want := map[string][]sensor.Name{
		"127.0.0.10": {{Host: "allowed.example", Own: true, TTL: 60}},
		"127.0.0.11": nil,
		"127.0.0.12": nil,
	}
	timeout := time.After(5 * time.Second)
	for len(want) > 0 {
		select {
		case ev := <-sink:
			names, ok := want[ev.IP.String()]
			if ev.Process.PID != uint32(res.PID) || ev.Port != 443 || !ok {
				continue
			}
			if !slices.Equal(ev.Names, names) {
				t.Errorf("the connect to %s carries the names %+v, want %+v", ev.IP, ev.Names, names)
			}
			delete(want, ev.IP.String())
		case <-timeout:
			t.Fatalf("no connect to %v", want)
		}
	}
	var doctor string
	for _, ch := range s.Checks() {
		if ch.Name == "host names" {
			doctor = ch.Message
			if ch.Status != sensor.OK {
				t.Errorf("doctor: %+v", ch)
			}
		}
	}
	for _, part := range []string{"1 answer(s) gave names", "dropped in the kernel: 1 not from a resolver"} {
		if !strings.Contains(doctor, part) {
			t.Errorf("doctor says %q, want %q", doctor, part)
		}
	}
	if strings.Contains(doctor, " 0 from a socket of another network namespace") {
		t.Errorf("doctor counted no answer in another network namespace: %q", doctor)
	}
}

// Run by the test process, which lives in pid 1's network namespace, the
// sensor learns the host's namespace on its own, so answers to the host's
// sockets give names: doctor's line says where names come from, not why
// none do.
func TestTheSensorKnowsTheHostNetworkNamespace(t *testing.T) {
	path, _ := testCgroup(t)
	_, s := watch(t, path)
	c := checkNamed(t, s, "host names")
	if c.Status == sensor.Fail && strings.Contains(c.Message, "namespace") {
		t.Fatalf("doctor: %+v", c)
	}
}

// hostNetnsResult is what mode hostns found.
type hostNetnsResult struct {
	OnLeader  bool   // the thread that left the host's namespace was the process's first
	Elsewhere string // what hostNetns said on that thread
	Here      string // and on another thread
}

// hostNetnsFromTwoThreads moves the thread of the main goroutine (at the
// start of the process, its first thread, which /proc/self names) into a
// new network namespace, then asks hostNetns on that thread and on another
// one, and says what each answered.
func hostNetnsFromTwoThreads() error {
	runtime.LockOSThread() // never unlocked: the process ends with it moved
	res := hostNetnsResult{OnLeader: unix.Gettid() == os.Getpid()}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return err
	}
	say := func(err error) string {
		if err != nil {
			return err.Error()
		}
		return ""
	}
	_, err := hostNetns()
	res.Elsewhere = say(err)
	done := make(chan error, 1)
	go func() {
		_, err := hostNetns()
		done <- err
	}()
	res.Here = say(<-done)
	return json.NewEncoder(os.Stdout).Encode(res)
}

// The host namespace is judged on the thread that reads it: a thread moved
// into another network namespace, the process's first one included, is
// refused there, and another thread of the same process still finds the
// host's. Before, the check read /proc/self, the first thread's, while the
// cookie came from a socket of the calling thread: a moved first thread
// turned names off for the whole process, and a moved calling thread gave
// another namespace's cookie as the host's.
func TestTheHostNamespaceIsJudgedPerThread(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = withMode("hostns")
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("mode hostns: %v", err)
	}
	var res hostNetnsResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatalf("mode hostns said %q: %v", b, err)
	}
	if !strings.Contains(res.Elsewhere, "network namespace of its own") {
		t.Errorf("on the moved thread (the first: %v) hostNetns said %q, want a refusal", res.OnLeader, res.Elsewhere)
	}
	if res.Here != "" {
		t.Errorf("on another thread (the moved one the first: %v) hostNetns said %q, want the host's namespace", res.OnLeader, res.Here)
	}
}

// floodQueries is how many queries the flooding child sends at once: far
// past the kernel's budget of one account (dnsRecords a second), so drops
// come however slow the machine is.
const floodQueries = 4 * dnsRecords

// dnsFloodChild, a child of dnsFloodClient in its network namespace that
// runs as nobody, sends
// floodQueries queries for flood.example on one connected socket, takes
// the answers that come within a second, connects to 127.0.0.20 port 443
// and says its PID.
func dnsFloodChild() error {
	c, err := net.Dial("udp4", testResolver)
	if err != nil {
		return err
	}
	defer c.Close()
	for i := range floodQueries {
		q, err := dnsMessage(uint16(100+i), "flood.example.", "")
		if err != nil {
			return err
		}
		if _, err := c.Write(q); err != nil {
			return err
		}
	}
	buf := make([]byte, 1500)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	for {
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	conn, err := net.Dial("udp4", "127.0.0.20:443")
	if err != nil {
		return err
	}
	_ = conn.Close()
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid()})
}

// dnsFloodClient, in its new network namespace, starts the test resolver,
// says the cookie of its namespace, and waits for the test. Then a child
// that runs as nobody, from the copy of the test binary every account may
// run (publicBinEnv), floods the resolver (dnsFloodChild); after it, this
// process, root, asks for
// allowed.example and connects to its address (127.0.0.10). It says what
// both did, and waits for the end of stdin.
func dnsFloodClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	resolver, err := net.ListenPacket("udp4", testResolver)
	if err != nil {
		return err
	}
	defer resolver.Close()
	go serveDNS(resolver, map[string]string{"allowed.example.": "127.0.0.10", "flood.example.": "127.0.0.20"})
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid()}
	_, res.Netns, err = cookieOf(fd)
	_ = unix.Close(fd)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	in := bufio.NewReader(os.Stdin)
	waitForTheTest(in)
	cmd := exec.Command(os.Getenv(publicBinEnv), "-test.run=^$")
	cmd.Env, cmd.Stderr = withMode("dnsfloodchild"), os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	sub := os.Getenv(floodUIDEnv)
	if sub != "" {
		// Root of a user namespace whose uid 0 is the host's uid sub, as
		// newuidmap maps a subordinate uid. A new user namespace changes
		// no uid: the child keeps the host's root until it sets uid 0
		// inside, which the mapping makes the host's uid sub.
		id, err := strconv.Atoi(sub)
		if err != nil {
			return err
		}
		m := []syscall.SysProcIDMap{{ContainerID: 0, HostID: id, Size: 1}}
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: m, GidMappings: m,
			Credential: &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}}
	}
	out, err := cmd.Output()
	if err != nil && sub != "" {
		res.Missing = "a user namespace with a mapped uid: " + err.Error()
		if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
			return err
		}
		waitForTheTest(in)
		return nil
	}
	if err != nil {
		return fmt.Errorf("the flooding child: %w", err)
	}
	var child clientResult
	if err := json.Unmarshal(out, &child); err != nil {
		return fmt.Errorf("the flooding child said %q: %w", out, err)
	}
	res.Child, res.Flooded = child.PID, "127.0.0.20"
	if res.Real, err = ask(11, "allowed.example.", true, nil); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	waitForTheTest(in)
	return nil
}

// floodUIDEnv names, for mode dnsflood, the host uid the flooding child
// runs as, as root of a user namespace; "": nobody, with no namespace.
const floodUIDEnv = "ZOYYA_SENSOR_TEST_FLOOD_UID"

// A subordinate uid counts as the person who owns its range: a child that
// runs as uid 200042, which a test /etc/subuid gives to nobody, floods the
// resolver from a user namespace; the kernel charges nobody, so the
// child's connect reads "name unknown", and root's name stays whole. Were
// the uid charged on its own, the connect would read whole: the reader
// judges it by its owner.
func TestADNSFloodOfASubordinateUIDMarksItsOwner(t *testing.T) {
	path, cg := testCgroup(t)
	_, bin := publicCopy(t)
	dir := t.TempDir()
	passwd, subuid := filepath.Join(dir, "passwd"), filepath.Join(dir, "subuid")
	if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subuid, []byte("nobody:200000:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const flooder = 200042
	c := startClient(t, cg, clientSpec{mode: "dnsflood", env: []string{publicBinEnv + "=" + bin, floodUIDEnv + "=" + strconv.Itoa(flooder)}})
	sink := make(chanSink, 4096)
	s := runSensorWith(t, New(Options{Cgroup: path, Netns: c.res.Netns, Accounts: account.NewTable(passwd, subuid),
		Resolvers: []netip.Addr{netip.MustParseAddrPort(testResolver).Addr()}}), sink)
	if _, err := io.WriteString(c.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	line, err := c.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	var res clientResult
	if err := json.Unmarshal(line, &res); err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	if res.Missing != "" {
		skipWithout(t, "user_namespaces", res.Missing)
	}
	var flooded, asked bool
	timeout := time.After(5 * time.Second)
	for !flooded || !asked {
		select {
		case ev := <-sink:
			if ev.Port != 443 {
				continue
			}
			switch {
			case ev.Process.PID == uint32(res.Child) && ev.IP.String() == res.Flooded:
				flooded = true
				if ev.UID != flooder || ev.NamesWhole {
					t.Errorf("the subordinate uid's connect: uid %d, whole %v; want %d, not whole", ev.UID, ev.NamesWhole, flooder)
				}
			case ev.Process.PID == uint32(res.PID) && ev.IP.String() == res.Real:
				asked = true
				if !ev.NamesWhole || len(ev.Names) != 1 {
					t.Errorf("root's connect: whole %v, names %+v; want whole, one name", ev.NamesWhole, ev.Names)
				}
			}
		case <-timeout:
			t.Fatalf("no connect: flooded %v, asked %v", flooded, asked)
		}
	}
	for _, ch := range s.Checks() {
		if ch.Name == sensor.NamesCompleteCheck && !strings.Contains(ch.Message, "1 account(s): "+names.WhyOver.Text()) {
			t.Errorf("doctor: %q; want one account past its budget", ch.Message)
		}
	}
}

// The DNS programs hold one account to its budget: a child of nobody that
// floods the resolver has records dropped in the kernel, and nobody's
// connect after the flood reads "name unknown" (its names are not whole),
// whatever later answers say. Root, which asks after the flood, still gets
// its name, whole; doctor counts the drops and names one account.
func TestADNSFloodStaysWithItsAccount(t *testing.T) {
	path, cg := testCgroup(t)
	_, bin := publicCopy(t)
	c := startClient(t, cg, clientSpec{mode: "dnsflood", env: []string{publicBinEnv + "=" + bin}})
	sink := make(chanSink, 4096)
	s := runSensorWith(t, New(Options{Cgroup: path, Netns: c.res.Netns,
		Resolvers: []netip.Addr{netip.MustParseAddrPort(testResolver).Addr()}}), sink)
	if _, err := io.WriteString(c.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	line, err := c.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	var res clientResult
	if err := json.Unmarshal(line, &res); err != nil {
		t.Fatalf("the client said %q: %v", line, err)
	}
	if res.Real != "127.0.0.10" || res.Flooded != "127.0.0.20" || res.Child == 0 {
		t.Fatalf("the client did %+v", res)
	}
	var flooded, asked bool
	timeout := time.After(5 * time.Second)
	for !flooded || !asked {
		select {
		case ev := <-sink:
			if ev.Port != 443 {
				continue
			}
			switch {
			case ev.Process.PID == uint32(res.Child) && ev.IP.String() == res.Flooded:
				flooded = true
				if ev.UID != nobody || ev.NamesWhole {
					t.Errorf("the flooder's connect: uid %d, whole %v; want nobody, not whole", ev.UID, ev.NamesWhole)
				}
			case ev.Process.PID == uint32(res.PID) && ev.IP.String() == res.Real:
				asked = true
				want := []sensor.Name{{Host: "allowed.example", Own: true, TTL: 60}}
				if !ev.NamesWhole || !slices.Equal(ev.Names, want) {
					t.Errorf("the other program's connect: whole %v, names %+v; want whole, %+v", ev.NamesWhole, ev.Names, want)
				}
			}
		case <-timeout:
			t.Fatalf("no connect: flooded %v, asked %v", flooded, asked)
		}
	}
	dropped := regexp.MustCompile(`(\d+) records past the budget of one account`)
	var seen bool
	for _, ch := range s.Checks() {
		switch ch.Name {
		case "host names":
			m := dropped.FindStringSubmatch(ch.Message)
			if m == nil || m[1] == "0" {
				t.Errorf("doctor counts no query dropped in the kernel: %q", ch.Message)
			}
		case sensor.NamesCompleteCheck:
			seen = true
			if !strings.Contains(ch.Message, "1 account(s): "+names.WhyOver.Text()) || strings.Contains(ch.Message, "every account") {
				t.Errorf("doctor: %q; want one account past its budget, no other accounts", ch.Message)
			}
		}
	}
	if !seen {
		t.Error("doctor has no line on complete host names")
	}
}
