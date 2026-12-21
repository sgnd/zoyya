//go:build linux && privileged

// The privileged tests load the programs into the running kernel. They run
// as root in CI (go test -tags privileged -exec sudo), and attach only to a
// cgroup made for the test; each client runs inside it and in a network
// namespace of its own, so no mistake here reaches the runner's own network.

package linux

import (
	"bufio"
	"context"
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
	PID              int
	TCP4, TCP6, UDP4 int // the ports it connected to
	// The start, in clock ticks, of the process and of the thread that
	// connected (mode thread only).
	LeaderTicks, ThreadTicks uint64
	Connects                 int // the UDP connects it made (mode flood only)
}

// asClient is the environment of this process with the helper mode set to
// connect. The first of two equal names would win in the program that
// execs, so the old one is taken out.
func asClient() []string {
	env := []string{helperEnv + "=connect"}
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
	case "sensor":
		return runSensorUntilKilled(os.Getenv("ZOYYA_SENSOR_TEST_CGROUP"))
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
	res := clientResult{PID: os.Getpid()}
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

// floodConnects is how many connects the flood helper makes: half again as
// many as the ring "conn" holds.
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
	return sensor.ParseStartTicks(b)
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
	sink := make(chanSink, 256)
	runSensor(t, cgroup, sink)
	return sink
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

// ringCapacity is how many records the ring "conn" holds: each takes an
// 8-byte header and the record, rounded up to 8 bytes.
const ringCapacity = (4 << 20) / (8 + recordSize)

// When zoyyad reads the ring slower than connects come, the programs count
// each record the full ring had no room for, the connect goes on, and
// doctor shows the count. The reader here takes one record and is stuck, so
// every connect past the ring's room is lost.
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
	n, err := lostRecords(s.lost)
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
