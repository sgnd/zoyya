//go:build linux && privileged

// The queue's tests run in a network namespace of the test's own: the
// helper "queueflows" makes it and holds it, the test puts the queue and its
// nft table there, and the helper makes each flow on command. Nothing
// reaches the runner's own network or its nft rules.

package linux

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// p99Budget is the most the 99th percentile of the time from taking a
// packet off the queue to its verdict may be, at 1,000 new connections a
// second (design, kind 8 budget: "recorded on the first run and held from
// then on"). The plan names no number; this one is 1/50 of the decision
// deadline, and every run logs what it measured.
const p99Budget = 10 * time.Millisecond

// flowReply is what the helper queueflows says of one command.
type flowReply struct {
	PID      int
	Src, Dst string
	Err      string
	// Took are the connect times of command "many", in µs.
	Took []int64
}

// queueFlows holds a network namespace of its own with lo up, says its PID,
// and runs one command a line until stdin ends, answering each with a line
// of JSON.
func queueFlows() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	// Ping sockets for root in this namespace only.
	if err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 0"), 0); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(flowReply{PID: os.Getpid()}); err != nil {
		return err
	}
	var held []io.Closer // sockets kept open until stdin ends
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		cmd, arg, _ := strings.Cut(in.Text(), " ")
		r, keep, err := queueFlow(cmd, arg)
		held = append(held, keep...)
		if err != nil {
			r.Err = err.Error()
		}
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return in.Err()
}

// bg carries the result of the helper's background connect (tcp4bg).
var bg chan flowReply

func queueFlow(cmd, arg string) (flowReply, []io.Closer, error) {
	switch cmd {
	case "tcp4", "tcp6", "own":
		if cmd == "own" { // move into the cgroup whose sockets skip the queue
			if err := os.WriteFile(filepath.Join(arg, "cgroup.procs"), []byte("0"), 0); err != nil {
				return flowReply{}, nil, err
			}
			cmd = "tcp4"
		}
		host := map[string]string{"tcp4": "127.0.0.1:0", "tcp6": "[::1]:0"}[cmd]
		ln, err := net.Listen(cmd, host)
		if err != nil {
			return flowReply{}, nil, err
		}
		c, err := net.DialTimeout(cmd, ln.Addr().String(), 5*time.Second)
		if err != nil {
			_ = ln.Close()
			return flowReply{}, nil, err
		}
		return flowReply{Src: c.LocalAddr().String(), Dst: c.RemoteAddr().String()}, []io.Closer{c, ln}, nil
	case "udp4c": // a connected UDP socket that sends
		to, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return flowReply{}, nil, err
		}
		c, err := net.Dial("udp4", to.LocalAddr().String())
		if err != nil {
			return flowReply{}, []io.Closer{to}, err
		}
		_, err = c.Write([]byte("x"))
		return flowReply{Src: c.LocalAddr().String(), Dst: c.RemoteAddr().String()}, []io.Closer{c, to}, err
	case "udp6s", "closed": // an unconnected send; "closed" closes the socket after it
		to, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			return flowReply{}, nil, err
		}
		from, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			return flowReply{}, []io.Closer{to}, err
		}
		_, err = from.WriteTo([]byte("x"), to.LocalAddr())
		r := flowReply{Src: from.LocalAddr().String(), Dst: to.LocalAddr().String()}
		if cmd == "closed" {
			_ = from.Close()
			return r, []io.Closer{to}, err
		}
		return r, []io.Closer{from, to}, err
	case "reuse", "wildcard":
		return twoOnOnePort(cmd)
	case "tcp4bg": // a connect that goes on in the background; "tcp4wait" answers how it went
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return flowReply{}, nil, err
		}
		dst := ln.Addr().String()
		bg = make(chan flowReply, 1)
		go func() {
			c, err := net.DialTimeout("tcp4", dst, 6*time.Second)
			r := flowReply{Dst: dst}
			if err != nil {
				r.Err = err.Error()
			} else {
				r.Src = c.LocalAddr().String()
				_ = c.Close()
			}
			bg <- r
		}()
		return flowReply{Dst: dst}, []io.Closer{ln}, nil
	case "tcp4wait":
		if bg == nil {
			return flowReply{}, nil, errors.New("no background connect")
		}
		r := <-bg
		bg = nil
		return r, nil, nil
	case "ping":
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		if err != nil {
			return flowReply{}, nil, err
		}
		f := os.NewFile(uintptr(fd), "ping")
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1}
		err = unix.Sendto(fd, echo, 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
		return flowReply{Src: "127.0.0.1:0", Dst: "127.0.0.1:0"}, []io.Closer{f}, err
	case "flood": // n UDP sends to n ports, as fast as they go; Took[0] counts the refused
		n, err := strconv.Atoi(arg)
		if err != nil {
			return flowReply{}, nil, err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return flowReply{}, nil, err
		}
		defer unix.Close(fd)
		var refused int64
		for i := range n {
			err := unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 20000 + i})
			if errors.Is(err, unix.EPERM) {
				refused++
			}
		}
		return flowReply{Dst: "127.0.0.1:20000", Took: []int64{refused}}, nil, nil
	case "floodas": // "UID MS": a process of that uid sends UDP to new ports for MS ms
		uid, ms, _ := strings.Cut(arg, " ")
		return floodAs(uid, ms)
	case "many": // n TCP connects at 1,000 a second
		n, err := strconv.Atoi(arg)
		if err != nil {
			return flowReply{}, nil, err
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return flowReply{}, nil, err
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		r := flowReply{Dst: ln.Addr().String()}
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for range n {
			<-tick.C
			start := time.Now()
			c, err := net.DialTimeout("tcp4", r.Dst, 5*time.Second)
			if err != nil {
				return r, nil, err
			}
			r.Took = append(r.Took, time.Since(start).Microseconds())
			_ = c.Close()
		}
		return r, nil, nil
	}
	return flowReply{}, nil, fmt.Errorf("no command %q", cmd)
}

// twoOnOnePort binds two UDP sockets to one port and sends from the first,
// unconnected. reuse: both on 127.0.0.1 with SO_REUSEPORT, a reuseport
// group. wildcard: the sender on 0.0.0.0 and the other on 127.0.0.1, with
// SO_REUSEADDR; either could have sent a packet from 127.0.0.1.
func twoOnOnePort(cmd string) (flowReply, []io.Closer, error) {
	opt, first := unix.SO_REUSEPORT, [4]byte{127, 0, 0, 1}
	if cmd == "wildcard" {
		opt, first = unix.SO_REUSEADDR, [4]byte{}
	}
	var closers []io.Closer
	bind := func(addr [4]byte, port int) (int, int, error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return 0, 0, err
		}
		closers = append(closers, os.NewFile(uintptr(fd), "udp"))
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, 1); err != nil {
			return 0, 0, err
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr, Port: port}); err != nil {
			return 0, 0, err
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			return 0, 0, err
		}
		return fd, sa.(*unix.SockaddrInet4).Port, nil
	}
	sender, port, err := bind(first, 0)
	if err != nil {
		return flowReply{}, closers, err
	}
	if _, _, err := bind([4]byte{127, 0, 0, 1}, port); err != nil {
		return flowReply{}, closers, err
	}
	to, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return flowReply{}, closers, err
	}
	closers = append(closers, to)
	dst := to.LocalAddr().(*net.UDPAddr)
	err = unix.Sendto(sender, []byte("x"), 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: dst.Port})
	return flowReply{Src: fmt.Sprintf("127.0.0.1:%d", port), Dst: dst.String()}, closers, err
}

// flowsClient is a running helper queueflows.
type flowsClient struct {
	t     *testing.T
	pid   int
	netns *os.File
	in    io.WriteCloser
	out   *bufio.Reader
}

// startFlows runs the helper queueflows in the cgroup cg and a network
// namespace of its own, and opens that namespace.
func startFlows(t *testing.T, cg *os.File) *flowsClient {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = withMode("queueflows")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: unix.CLONE_NEWNET}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &flowsClient{t: t, in: in, out: bufio.NewReader(out)}
	t.Cleanup(func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("the helper queueflows: %v", err)
		}
	})
	c.pid = c.read().PID
	if c.netns, err = os.Open(fmt.Sprintf("/proc/%d/ns/net", c.pid)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.netns.Close() })
	requireQueue(t, int(c.netns.Fd()))
	return c
}

// requireQueue skips the test for lack of feature "nfqueue" when the
// kernel has no nfnetlink queue, or no nft queue or socket cgroupv2
// expression, in netns.
func requireQueue(t *testing.T, netns int) {
	t.Helper()
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, NetNS: netns, Copymode: nfqueue.NfQnlCopyPacket})
	if err == nil {
		ctx, cancel := context.WithCancel(context.Background())
		err = nf.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(error) int { return 1 })
		cancel()
		_ = nf.Close()
	}
	if err == nil {
		if err = addQueueTable(netns, queueNum, 1, 1, tableState{}); err == nil {
			_, err = service.RemoveQueueTable(netns)
		}
	}
	// Without the queue subsystem (after Open's try to load it) nfnetlink
	// answers EINVAL, which reads as an unbind error: name the real cause.
	// The cilium/ci-kernels images of the VM jobs are built without
	// CONFIG_NETFILTER_NETLINK_QUEUE.
	if _, serr := os.Stat("/proc/net/netfilter/nfnetlink_queue"); err != nil && serr != nil {
		err = fmt.Errorf("the kernel has no nfnetlink_queue (CONFIG_NETFILTER_NETLINK_QUEUE): %w", err)
	}
	if err != nil {
		skipWithout(t, "nfqueue", err.Error())
	}
}

func (c *flowsClient) read() flowReply {
	c.t.Helper()
	line, err := c.out.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("the helper said %q: %v", line, err)
	}
	var r flowReply
	if err := json.Unmarshal(line, &r); err != nil {
		c.t.Fatalf("the helper said %q: %v", line, err)
	}
	return r
}

// try runs one command and returns its reply, failed or not.
func (c *flowsClient) try(cmd string) flowReply {
	c.t.Helper()
	if _, err := io.WriteString(c.in, cmd+"\n"); err != nil {
		c.t.Fatal(err)
	}
	return c.read()
}

// do runs one command, and fails the test when it failed.
func (c *flowsClient) do(cmd string) flowReply {
	c.t.Helper()
	if _, err := io.WriteString(c.in, cmd+"\n"); err != nil {
		c.t.Fatal(err)
	}
	r := c.read()
	if r.Err != "" {
		c.t.Fatalf("%s: %s", cmd, r.Err)
	}
	return r
}

func (r flowReply) flow(t *testing.T, proto uint8) flow {
	t.Helper()
	src, err := netip.ParseAddrPort(r.Src)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := netip.ParseAddrPort(r.Dst)
	if err != nil {
		t.Fatal(err)
	}
	return flow{Src: src, Dst: dst, Proto: proto}
}

// joins collects the queue's joins by destination.
type joins struct {
	mu   sync.Mutex
	got  map[netip.AddrPort][]joinResult
	took []time.Duration
}

func (j *joins) add(f flow, r joinResult, took time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	k := netip.AddrPortFrom(f.Dst.Addr().Unmap(), f.Dst.Port())
	j.got[k] = append(j.got[k], r)
	j.took = append(j.took, took)
}

// wait returns the first join of a flow to dst, within 5 seconds.
func (j *joins) wait(t *testing.T, dst string) joinResult {
	t.Helper()
	d := netip.MustParseAddrPort(dst)
	d = netip.AddrPortFrom(d.Addr().Unmap(), d.Port())
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		j.mu.Lock()
		rs := j.got[d]
		j.mu.Unlock()
		if len(rs) > 0 {
			return rs[0]
		}
	}
	t.Fatalf("no join of a flow to %s", dst)
	return joinResult{}
}

func (j *joins) seen(dst string) bool {
	d := netip.MustParseAddrPort(dst)
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.got[netip.AddrPortFrom(d.Addr().Unmap(), d.Port())]) > 0
}

// queueSensor runs a sensor with the queue in the helper's namespace; the
// cgroup own skips the queue. stop ends it and returns Run's error.
func queueSensor(t *testing.T, path string, c *flowsClient, own string) (*Sensor, *joins, func() error) {
	t.Helper()
	return deciderSensor(t, path, c, own, nil)
}

// deciderSensor is queueSensor with d deciding each flow.
func deciderSensor(t *testing.T, path string, c *flowsClient, own string, d sensor.Decider) (*Sensor, *joins, func() error) {
	t.Helper()
	return sinkSensor(t, path, c, own, d, discard{})
}

// sinkSensor is deciderSensor with sink as Run's sink.
func sinkSensor(t *testing.T, path string, c *flowsClient, own string, d sensor.Decider, sink sensor.Sink, tweak ...func(*queueOptions)) (*Sensor, *joins, func() error) {
	t.Helper()
	j := &joins{got: map[netip.AddrPort][]joinResult{}}
	rel := strings.TrimPrefix(own, rootCgroup)
	s := New(Options{Cgroup: path, Queue: true, queue: queueOptions{netns: int(c.netns.Fd()), own: rel, joined: j.add, decider: d}})
	for _, f := range tweak {
		f(s.queue)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, sink) }()
	var once sync.Once
	var runErr error
	stop := func() error {
		once.Do(func() { cancel(); runErr = <-errc })
		return runErr
	}
	t.Cleanup(func() { _ = stop() })
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the queue did not start: %+v", s.Checks())
		}
		if queueRuns(s) {
			return s, j, stop
		}
	}
}

func queueRuns(s *Sensor) bool {
	for _, c := range s.Checks() {
		if c.Name == queueCheckName && c.Status == sensor.OK {
			return true
		}
	}
	return false
}

// otherCgroup makes a second cgroup for the test, beside the sensor's.
func otherCgroup(t *testing.T) string {
	t.Helper()
	p := filepath.Join(rootCgroup, "zoyya-own-"+strconv.Itoa(os.Getpid())+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(p); err != nil {
			t.Errorf("removing %s: %v", p, err)
		}
	})
	return p
}

// tableIn tells whether the queue's table is in the namespace.
func tableIn(t *testing.T, netns *os.File) bool {
	t.Helper()
	c, err := nftConn(int(netns.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	tables, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range tables {
		if tb.Name == service.QueueTable {
			return true
		}
	}
	return false
}

// Each kind of flow joins to its socket and its program, or to an unknown
// program with the right cause, and every one is accepted: TCP over IPv4
// and IPv6, a connected UDP socket, an unconnected UDP send over IPv6, a
// reuseport group, a wildcard sender beside another socket on its port, and
// a ping socket. A socket closed after its send joins to nothing.
func TestTheQueueJoinsEachFlowAndAcceptsIt(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	s, j, _ := queueSensor(t, path, c, otherCgroup(t))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		cmd string
		why joinWhy
	}{
		{"tcp4", joinProven}, {"tcp6", joinProven}, {"udp4c", joinProven}, {"udp6s", joinProven},
		{"reuse", joinMany}, {"wildcard", joinMany}, {"ping", joinNotServed},
	} {
		r := c.do(tt.cmd) // an error here is a flow that did not pass
		got := j.wait(t, r.Dst)
		if got.Why != tt.why {
			t.Errorf("%s: join %v, want %v", tt.cmd, got.Why, tt.why)
			continue
		}
		if tt.why == joinProven {
			if ev := got.Event; ev.Process.PID != uint32(c.pid) || ev.Program.Why != sensor.WhyProven || ev.Program.Path != self {
				t.Errorf("%s: event %+v, want pid %d running %s", tt.cmd, ev, c.pid, self)
			}
		}
	}
	// The closed socket: its packet may join before the close; a join after
	// it finds no socket.
	r := c.do("closed")
	q := &queue{o: queueOptions{netns: int(c.netns.Fd())}, s: s}
	q.snaps = &snapshots{run: q.kernelRun}
	src := diagSource(t, c, s, q)
	if got := joinFlow(src, r.flow(t, protoUDP), bootNS()); got.Why != joinNoSocket {
		t.Errorf("closed: join %v, want no socket", got.Why)
	}
	if !strings.Contains(checkOf(s, queueCheckName).Message, "many sockets") {
		t.Errorf("doctor: %q", checkOf(s, queueCheckName).Message)
	}
}

func diagSource(t *testing.T, c *flowsClient, s *Sensor, q *queue) *liveSource {
	t.Helper()
	conn, err := dialDiag(int(c.netns.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	src := &liveSource{diag: conn, s: s, q: q}
	t.Cleanup(src.close)
	return src
}

func checkOf(s *Sensor, name string) sensor.Check {
	for _, c := range s.Checks() {
		if c.Name == name {
			return c
		}
	}
	return sensor.Check{}
}

// zoyyad's own sockets never wait on zoyyad: a flow of the cgroup that
// skips the queue passes and is never queued.
func TestTheOwnCgroupSkipsTheQueue(t *testing.T) {
	path, cg := testCgroup(t)
	own := otherCgroup(t)
	c := startFlows(t, cg)
	_, j, _ := queueSensor(t, path, c, own)
	before := c.do("tcp4") // from the sensor's cgroup: queued
	j.wait(t, before.Dst)
	r := c.do("own " + own)
	time.Sleep(200 * time.Millisecond)
	if j.seen(r.Dst) {
		t.Fatalf("a flow of the own cgroup to %s was queued", r.Dst)
	}
}

// At 1,000 new connections a second, the time from taking a packet to its
// verdict stays within the budget at the 99th percentile. 1,500 connects
// stay within one account's limit of new flows (a burst of 1,000, then 500
// a second), so none is dropped before the queue.
func TestTheQueueKeepsItsLatencyBudget(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	_, j, _ := queueSensor(t, path, c, otherCgroup(t))
	r := c.do("many 1500")
	// The callback runs right after each verdict: give the last a moment.
	var took []time.Duration
	for end := time.Now().Add(2 * time.Second); len(took) < 1500 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		j.mu.Lock()
		took = append([]time.Duration(nil), j.took...)
		j.mu.Unlock()
	}
	conn := make([]time.Duration, len(r.Took))
	for i, us := range r.Took {
		conn[i] = time.Duration(us) * time.Microsecond
	}
	p99 := percentile(took, 99)
	t.Logf("%d verdicts: p50 %s, p99 %s; connect p99 %s (budget %s)", len(took), percentile(took, 50), p99, percentile(conn, 99), p99Budget)
	if len(took) < 1500 {
		t.Fatalf("%d verdicts, want at least 1500", len(took))
	}
	if p99 > p99Budget {
		t.Fatalf("p99 %s from queue to verdict, budget %s", p99, p99Budget)
	}
}

// A clean stop removes the table, and flows pass after it.
func TestAStopRemovesTheTable(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	_, _, stop := queueSensor(t, path, c, otherCgroup(t))
	if !tableIn(t, c.netns) {
		t.Fatal("no table while the queue runs")
	}
	if err := stop(); err != nil {
		t.Fatalf("the sensor: %v", err)
	}
	if tableIn(t, c.netns) {
		t.Fatal("the table is still there after a clean stop")
	}
	c.do("tcp4")
}

// With the table left and nothing on the queue, as after a crash, a new
// flow passes: the queue rule has the bypass flag. Uninstall then removes
// the table.
func TestBypassPassesWithNoListener(t *testing.T) {
	_, cg := testCgroup(t)
	own := otherCgroup(t)
	c := startFlows(t, cg)
	level, id, err := ownCgroup(strings.TrimPrefix(own, rootCgroup))
	if err != nil {
		t.Fatal(err)
	}
	if err := addQueueTable(int(c.netns.Fd()), queueNum, level, id, tableState{}); err != nil {
		t.Fatal(err)
	}
	c.do("tcp4")
	c.do("udp4c")
	removed, err := service.RemoveQueueTable(int(c.netns.Fd()))
	if err != nil || !removed {
		t.Fatalf("removing the table: %v, %v", removed, err)
	}
	if removed, err := service.RemoveQueueTable(int(c.netns.Fd())); err != nil || removed {
		t.Fatalf("removing it again: %v, %v", removed, err)
	}
}

// A full queue passes packets, never drops them: a listener that never
// answers, a queue of one packet, and TCP's next SYN passes (fail-open).
func TestAFullQueuePasses(t *testing.T) {
	_, cg := testCgroup(t)
	own := otherCgroup(t)
	c := startFlows(t, cg)
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, NetNS: int(c.netns.Fd()), MaxQueueLen: 1,
		MaxPacketLen: queueCopy, Copymode: nfqueue.NfQnlCopyPacket, Flags: nfqueue.NfQaCfgFlagFailOpen})
	if err != nil {
		t.Fatal(err)
	}
	defer nf.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := nf.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(error) int { return 0 }); err != nil {
		t.Fatal(err)
	}
	level, id, err := ownCgroup(strings.TrimPrefix(own, rootCgroup))
	if err != nil {
		t.Fatal(err)
	}
	if err := addQueueTable(int(c.netns.Fd()), queueNum, level, id, tableState{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = service.RemoveQueueTable(int(c.netns.Fd())) }()
	c.do("udp4c") // takes the one place, never answered
	c.do("tcp4")  // the queue is full: passes
	if _, err := service.RemoveQueueTable(int(c.netns.Fd())); err != nil && !errors.Is(err, unix.ENOENT) {
		t.Fatal(err)
	}
}

// In each strict mode a full queue drops: a listener that never answers
// (a stalled reader), a queue of one packet, and no new flow passes while
// it is full. The way back holds: once the mode fails open the next flow
// passes, and with the listener gone, as after a crash, the bypass flag
// passes every flow until the table is removed.
func TestAFullQueueDropsInAStrictMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    sensor.FailState
	}{
		{"silent-deny", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}},
		{"block-all", sensor.FailState{Closed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cg := testCgroup(t)
			own := otherCgroup(t)
			c := startFlows(t, cg)
			netns := int(c.netns.Fd())
			// Opened as an open mode opens it, then switched live, as a
			// mode change does.
			nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, NetNS: netns, MaxQueueLen: 1,
				MaxPacketLen: queueCopy, Copymode: nfqueue.NfQnlCopyPacket, Flags: queueFlags(sensor.FailState{})})
			if err != nil {
				t.Fatal(err)
			}
			closed := false
			defer func() {
				if !closed {
					_ = nf.Close()
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var errs []error
			var mu sync.Mutex
			if err := nf.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(err error) int {
				if ctx.Err() != nil { // the test closed the queue: its socket's errors end the reader
					return 1
				}
				var op *netlink.OpError
				if errors.As(err, &op) && op.Timeout() {
					return 0
				}
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				return 0
			}); err != nil {
				t.Fatal(err)
			}
			if err := setFullAction(nf, queueNum, tc.f); err != nil {
				t.Fatal(err)
			}
			level, id, err := ownCgroup(strings.TrimPrefix(own, rootCgroup))
			if err != nil {
				t.Fatal(err)
			}
			if err := addQueueTable(netns, queueNum, level, id, tableState{}); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = service.RemoveQueueTable(netns) }()
			c.do("udp4c") // takes the one place, never answered
			for range 2 {
				if r := c.try("tcp4"); r.Err == "" {
					t.Fatalf("a connect to %s passed a full queue in %s", r.Dst, tc.name)
				}
			}
			// The mode fails open again: the full queue passes.
			if err := setFullAction(nf, queueNum, sensor.FailState{}); err != nil {
				t.Fatal(err)
			}
			if r := c.try("tcp4"); r.Err != "" {
				t.Fatalf("a full queue after the mode opened: %s", r.Err)
			}
			// The listener gone, the table left: bypass passes.
			cancel()
			closed = true
			if err := nf.Close(); err != nil {
				t.Fatal(err)
			}
			if r := c.try("tcp4"); r.Err != "" {
				t.Fatalf("with no listener, as after a crash: %s", r.Err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, err := range errs {
				t.Errorf("the queue's socket: %v", err)
			}
		})
	}
}

// A switch the kernel refuses reaches the reader's error function, which
// ends the queue in runQueue: here the switch names a queue this socket is
// not bound to.
func TestARefusedSwitchReachesTheErrorFunction(t *testing.T) {
	_, cg := testCgroup(t)
	c := startFlows(t, cg)
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, NetNS: int(c.netns.Fd()),
		MaxPacketLen: queueCopy, Copymode: nfqueue.NfQnlCopyPacket, Flags: queueFlags(sensor.FailState{})})
	if err != nil {
		t.Fatal(err)
	}
	defer nf.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	refused := make(chan error, 1)
	if err := nf.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(err error) int {
		if ctx.Err() != nil {
			return 1
		}
		var op *netlink.OpError
		if errors.As(err, &op) && op.Timeout() {
			return 0
		}
		select {
		case refused <- err:
		default:
		}
		return 0
	}); err != nil {
		t.Fatal(err)
	}
	if err := setFullAction(nf, queueNum+1, sensor.FailState{Closed: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-refused:
		t.Logf("refused: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("a switch of a queue this socket is not bound to was not refused")
	}
}

// A reader error ends the queue in a strict mode: no connect passes while
// it is down, and the sensor says so. With a restart the queue comes back
// and keeps the mode; without one the heartbeat is the drop state, the
// queue's doctor line fails, and Beat reports it so systemd restarts zoyyad.
func TestAQueueThatEndsKeepsAStrictModeClosed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		f        sensor.FailState
		restarts int
	}{
		// The helper's connects go to loopback, so allow-localhost is off:
		// its allow list would pass them by design.
		{"silent-deny, restarted", sensor.FailState{Closed: true, AllowDNS: true}, 3},
		{"block-all, restarted", sensor.FailState{Closed: true}, 3},
		{"silent-deny, not restarted", sensor.FailState{Closed: true, AllowDNS: true}, -1},
		{"block-all, not restarted", sensor.FailState{Closed: true}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			p := &policySink{}
			p.set(tc.f)
			inject := make(chan error, 1)
			s, _, _ := sinkSensor(t, path, c, otherCgroup(t), nil, p, func(o *queueOptions) {
				o.inject, o.restarts = inject, tc.restarts
			})
			done := make(chan struct{})
			beats := make(chan struct{})
			go func() {
				defer close(beats)
				tk := time.NewTicker(200 * time.Millisecond)
				defer tk.Stop()
				for {
					select {
					case <-done:
						return
					case <-tk.C:
						_ = s.Beat()
					}
				}
			}()
			t.Cleanup(func() { close(done); <-beats })
			inject <- errors.New("an injected reader error")
			// Watch through the end and the restart: no connect passes.
			for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
				if r := c.try("tcp4"); r.Err == "" {
					t.Fatalf("a connect to %s passed while the queue was down in %s", r.Dst, tc.name)
				}
			}
			q := checkOf(s, queueCheckName)
			if tc.restarts < 0 {
				if q.Status != sensor.Fail || s.Beat() == nil {
					t.Fatalf("not restarted: queue line %+v, Beat nil; want a failed line and a failed beat", q)
				}
				return
			}
			if q.Status != sensor.OK || s.Beat() != nil {
				t.Fatalf("restarted: queue line %+v; want it running again", q)
			}
		})
	}
}

// holdDecider holds the first flow it is asked about until release is
// closed, then drops it; it drops every other flow at once.
type holdDecider struct {
	asked   chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *holdDecider) Decide(sensor.Event) sensor.Decision {
	first := false
	h.once.Do(func() { first = true; close(h.asked) })
	if first {
		<-h.release
	}
	return sensor.Decision{Verdict: sensor.Drop, By: "rule"}
}

// A connect whose SYN the queue held when it ended does not get through
// afterwards: its next SYN skips the connect hook (that ran once, while
// zoyyad beat), so only the table can stop it. In a strict mode the table
// then holds new flows closed until the queue runs again.
func TestAConnectInFlightWhenTheQueueEndsDoesNotPass(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    sensor.FailState
	}{
		{"silent-deny", sensor.FailState{Closed: true, AllowDNS: true}},
		{"block-all", sensor.FailState{Closed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			p := &policySink{}
			p.set(tc.f)
			inject := make(chan error, 1)
			h := &holdDecider{asked: make(chan struct{}), release: make(chan struct{})}
			s, _, _ := sinkSensor(t, path, c, otherCgroup(t), h, p, func(o *queueOptions) {
				o.inject, o.restarts = inject, -1
			})
			done := make(chan struct{})
			beats := make(chan struct{})
			go func() {
				defer close(beats)
				tk := time.NewTicker(200 * time.Millisecond)
				defer tk.Stop()
				for {
					select {
					case <-done:
						return
					case <-tk.C:
						_ = s.Beat()
					}
				}
			}()
			t.Cleanup(func() { close(done); <-beats })
			c.do("tcp4bg")
			select {
			case <-h.asked: // its SYN waits in the queue
			case <-time.After(5 * time.Second):
				t.Fatal("the background connect never reached the decider")
			}
			inject <- errors.New("an injected reader error")
			for end := time.Now().Add(5 * time.Second); !s.queueDown.Load(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the queue did not end")
				}
			}
			close(h.release)
			if r := c.try("tcp4wait"); r.Err == "" {
				t.Fatalf("a connect in flight when the queue ended got through to %s in %s", r.Dst, tc.name)
			}
		})
	}
}

// holdingRules counts the queue rules without bypass in the table of
// netns: those drop new flows while no reader listens.
func holdingRules(t *testing.T, netns int) int {
	t.Helper()
	c, err := nftConn(netns)
	if err != nil {
		t.Fatal(err)
	}
	tbl := &nftables.Table{Name: service.QueueTable, Family: nftables.TableFamilyINet}
	rules, err := c.GetRules(tbl, &nftables.Chain{Name: "output", Table: tbl})
	if err != nil {
		return 0 // no table
	}
	n := 0
	for _, r := range rules {
		for _, e := range r.Exprs {
			if q, ok := e.(*expr.Queue); ok && q.Flag&expr.QueueFlagBypass == 0 {
				n++
			}
		}
	}
	return n
}

// With no reader on the queue, as at a start before the queue listens, or
// after a crash, the table of a strict mode drops every new flow but its
// allow list; the table of an open mode passes it, so the fail-open choice
// still opens.
func TestWithNoReaderAStrictTableHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    sensor.FailState
		pass bool
	}{
		{"silent-deny", sensor.FailState{Closed: true, AllowDNS: true}, false},
		{"silent-deny, allow-localhost", sensor.FailState{Closed: true, AllowLocalhost: true}, true},
		{"block-all", sensor.FailState{Closed: true}, false},
		{"silent-allow", sensor.FailState{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cg := testCgroup(t)
			own := otherCgroup(t)
			c := startFlows(t, cg)
			netns := int(c.netns.Fd())
			level, id, err := ownCgroup(strings.TrimPrefix(own, rootCgroup))
			if err != nil {
				t.Fatal(err)
			}
			if err := addQueueTable(netns, queueNum, level, id, tableFor(tc.f, nil)); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = service.RemoveQueueTable(netns) }()
			r := c.try("tcp4") // to loopback
			if passed := r.Err == ""; passed != tc.pass {
				t.Fatalf("%s with no reader: passed %v, want %v (%s)", tc.name, passed, tc.pass, r.Err)
			}
		})
	}
}

// At start a strict mode holds before the queue listens and before the
// first heartbeat: the table goes in first.
func TestAStrictStartHoldsBeforeTheQueueListens(t *testing.T) {
	for _, f := range []sensor.FailState{{Closed: true, AllowDNS: true}, {Closed: true}} {
		path, cg := testCgroup(t)
		c := startFlows(t, cg)
		p := &policySink{}
		p.set(f)
		s := New(Options{Cgroup: path, Queue: true, queue: queueOptions{netns: int(c.netns.Fd()),
			own: strings.TrimPrefix(otherCgroup(t), rootCgroup)}})
		s.policy = p
		s.holdAtStart()
		netns := int(c.netns.Fd())
		if holdingRules(t, netns) == 0 {
			t.Fatalf("%+v: no holding rule at start", f)
		}
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("%+v: a connect passed at start", f)
		}
		_, _ = service.RemoveQueueTable(netns)
	}
}

// A clean stop of a strict mode while the unit stays enabled (a restart, an
// upgrade) leaves the table, so nothing passes until the next zoyyad
// listens; a stop with the unit disabled (a removal, an uninstall) removes
// it.
func TestAStopKeepsAStrictModeHeldAcrossARestart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		f       sensor.FailState
		enabled bool
	}{
		{"silent-deny, upgrade", sensor.FailState{Closed: true, AllowDNS: true}, true},
		{"block-all, upgrade", sensor.FailState{Closed: true}, true},
		{"block-all, removal", sensor.FailState{Closed: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			p := &policySink{}
			p.set(tc.f)
			_, _, stop := sinkSensor(t, path, c, otherCgroup(t), nil, p, func(o *queueOptions) {
				enabled := tc.enabled
				o.enabled = func() bool { return enabled }
			})
			_ = stop()
			netns := int(c.netns.Fd())
			if !tc.enabled {
				if holdingRules(t, netns) != 0 {
					t.Fatal("the table stayed after a stop with the unit disabled")
				}
				return
			}
			defer func() { _, _ = service.RemoveQueueTable(netns) }()
			if holdingRules(t, netns) == 0 {
				t.Fatal("no holding rule after the stop")
			}
			if r := c.try("tcp4"); r.Err == "" {
				t.Fatalf("a connect passed between the stop and the next start in %s", tc.name)
			}
			// The next zoyyad takes the table over.
			sinkSensor(t, path, c, otherCgroup(t), nil, p)
		})
	}
}

// A mode change rewrites the table: into an open mode the table bypasses,
// so a stop leaves nothing that holds; into a strict mode it holds, so an
// ended queue keeps the mode.
func TestAModeChangeRewritesTheTable(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	p := &policySink{}
	p.set(sensor.FailState{})
	inject := make(chan error, 1)
	s, _, _ := sinkSensor(t, path, c, otherCgroup(t), nil, p, func(o *queueOptions) {
		o.inject, o.restarts = inject, -1
	})
	netns := int(c.netns.Fd())
	if holdingRules(t, netns) != 0 {
		t.Fatal("an open mode's table holds")
	}
	p.set(sensor.FailState{Closed: true})
	for end := time.Now().Add(5 * time.Second); holdingRules(t, netns) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the table did not follow the change into block-all")
		}
	}
	p.set(sensor.FailState{})
	for end := time.Now().Add(5 * time.Second); holdingRules(t, netns) != 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the table did not follow the change back to silent-allow")
		}
	}
	p.set(sensor.FailState{Closed: true})
	for end := time.Now().Add(5 * time.Second); holdingRules(t, netns) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the table did not follow the second change into block-all")
		}
	}
	inject <- errors.New("an injected reader error")
	for end := time.Now().Add(5 * time.Second); !s.queueDown.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the queue did not end")
		}
	}
	defer func() { _, _ = service.RemoveQueueTable(netns) }()
	if holdingRules(t, netns) == 0 {
		t.Fatal("the table of block-all went with the queue")
	}
}

// A clean stop of a strict mode asks systemctl whether the unit stays
// enabled. A fake systemctl first on PATH gives each answer: the table
// stays on every answer but a sure "disabled", also when systemctl cannot
// reach systemd or takes too long.
func TestAStopKeepsAStrictModeTableUnlessSystemdSaysDisabled(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		keep         bool
	}{
		{"bus error", "echo 'Failed to connect to bus: No such file or directory' >&2; exit 1", true},
		{"timeout", "sleep 30", true},
		{"no answer, exit 1", "exit 1", true},
		{"enabled", "echo enabled", true},
		{"disabled", "echo disabled; exit 1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			p := &policySink{}
			p.set(sensor.FailState{Closed: true})
			_, _, stop := sinkSensor(t, path, c, otherCgroup(t), nil, p)
			began := time.Now()
			_ = stop()
			if took := time.Since(began); took > 8*time.Second {
				t.Errorf("the stop took %v: a systemctl that hangs holds it", took)
			}
			netns := int(c.netns.Fd())
			defer func() { _, _ = service.RemoveQueueTable(netns) }()
			removed, err := service.RemoveQueueTable(netns)
			if err != nil {
				t.Fatal(err)
			}
			if removed != tc.keep {
				t.Fatalf("systemctl %s: the table stayed %v, want %v", tc.name, removed, tc.keep)
			}
		})
	}
}

// dropProgram drops the flows of one program and lets every other pass.
type dropProgram struct {
	path  string
	mu    sync.Mutex
	asked int
}

func (d *dropProgram) Decide(ev sensor.Event) sensor.Decision {
	d.mu.Lock()
	d.asked++
	path := d.path
	d.mu.Unlock()
	if ev.Program.Path == path {
		return sensor.Decision{Verdict: sensor.Drop, By: "rule"}
	}
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
}

// A flow the decider drops does not go out: the helper's TCP connect
// never completes, and its UDP send never reaches the listener. A flow of
// another program passes.
func TestADroppedVerdictHoldsTheFlowBack(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := &dropProgram{path: self}
	s, _, _ := deciderSensor(t, path, c, otherCgroup(t), d)
	if r := c.try("tcp4"); r.Err == "" {
		t.Fatalf("the connect to %s went through a drop", r.Dst)
	}
	d.mu.Lock()
	d.path = "/nowhere"
	d.mu.Unlock()
	if r := c.try("tcp4"); r.Err != "" {
		t.Fatalf("a flow the decider lets pass: %s", r.Err)
	}
	if msg := checkOf(s, queueCheckName).Message; !strings.Contains(msg, "dropped") || strings.Contains(msg, " 0 dropped") {
		t.Errorf("doctor: %q", msg)
	}
}

// One account's flood of new flows is dropped before the queue, past its
// burst: the sends past it are refused (EPERM) and never queued.
func TestAFloodFromOneAccountIsDroppedBeforeTheQueue(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	_, j, _ := queueSensor(t, path, c, otherCgroup(t))
	const n = 4000
	r := c.do("flood " + strconv.Itoa(n))
	time.Sleep(500 * time.Millisecond)
	j.mu.Lock()
	queued := len(j.took)
	j.mu.Unlock()
	refused := r.Took[0]
	t.Logf("%d sends: %d refused, %d queued", n, refused, queued)
	if refused == 0 || queued >= n || int64(queued)+refused > n {
		t.Fatalf("%d sends: %d refused, %d queued; want the flood held back before the queue", n, refused, queued)
	}
}

// floodAs starts a copy of the test binary as uid, in the helper's
// network namespace and cgroup, that floods UDP sends for ms
// milliseconds. The copy lies in a folder any account can read, since the
// test binary's own folder may not be. Closing the closer waits for it.
func floodAs(uid, ms string) (flowReply, []io.Closer, error) {
	id, err := strconv.ParseUint(uid, 10, 32)
	if err != nil {
		return flowReply{}, nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return flowReply{}, nil, err
	}
	dir, err := os.MkdirTemp("", "zoyya-floodas-")
	if err != nil {
		return flowReply{}, nil, err
	}
	bin := filepath.Join(dir, "flood")
	b, err := os.ReadFile(self)
	if err == nil {
		err = os.WriteFile(bin, b, 0o755)
	}
	if err == nil {
		err = os.Chmod(dir, 0o755)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return flowReply{}, nil, err
	}
	cmd := exec.Command(bin, "-test.run=^$")
	cmd.Env = append(withMode("udpflood"), "ZOYYA_FLOOD_MS="+ms)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(id), Gid: uint32(id)}}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return flowReply{}, nil, err
	}
	return flowReply{PID: cmd.Process.Pid}, []io.Closer{closerFunc(func() error {
		err := cmd.Wait()
		return errors.Join(err, os.RemoveAll(dir))
	})}, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// udpFlood sends UDP to a new loopback port each time, as fast as it
// goes, for ZOYYA_FLOOD_MS milliseconds.
func udpFlood() error {
	ms, err := strconv.Atoi(os.Getenv("ZOYYA_FLOOD_MS"))
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	end := time.Now().Add(time.Duration(ms) * time.Millisecond)
	for i := 0; time.Now().Before(end); i++ {
		_ = unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 10000 + i%50000})
	}
	return nil
}

// While one account floods the queue past its share, another account's
// flows are still decided by the rules: a connect the decider drops does
// not get through as an undecided flow. Only the flooding account's
// packets past its share are dropped unasked.
func TestAFloodOfOneAccountLeavesOthersDecided(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := &dropProgram{path: self}
	s, _, _ := deciderSensor(t, path, c, otherCgroup(t), d)
	c.do("floodas 65534 20000")
	time.Sleep(3 * time.Second) // the flood fills its lane
	for i := range 3 {
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("connect %d of root went through undecided during the flood", i)
		}
	}
	msg := checkOf(s, queueCheckName).Message
	t.Logf("doctor: %s", msg)
	if !strings.Contains(msg, "held its share of the queue") {
		t.Fatalf("the flood never passed its share: %q", msg)
	}
}

// In a mode that fails closed, a queued flow nothing decides is dropped:
// here no decider runs, so every flow is undecided. Once the mode fails
// open, the same flow passes.
func TestAnUndecidedFlowIsDroppedInAStrictMode(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	p := &policySink{}
	p.set(sensor.FailState{Closed: true})
	s, _, _ := sinkSensor(t, path, c, otherCgroup(t), nil, p)
	// The decision loop's heartbeat, so the drop is the queue's, never the
	// hook's fail state.
	done := make(chan struct{})
	beats := make(chan struct{})
	go func() {
		defer close(beats)
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				_ = s.Beat()
			}
		}
	}()
	t.Cleanup(func() { close(done); <-beats })
	if r := c.try("tcp4"); r.Err == "" {
		t.Fatalf("an undecided connect to %s passed in a strict mode", r.Dst)
	} else if strings.Contains(r.Err, "not permitted") {
		t.Fatalf("the hook refused the connect (%s), not the queue", r.Err)
	}
	p.set(sensor.FailState{})
	if r := c.try("tcp4"); r.Err != "" {
		t.Fatalf("an undecided connect in an open mode: %s", r.Err)
	}
}

// strictQueueHelper runs a sensor with the queue, in a strict mode, in the
// network namespace ZOYYA_TEST_NETNS names, says "queued" once the queue
// runs, and runs until it is killed.
func strictQueueHelper() error {
	ns, err := os.Open(os.Getenv("ZOYYA_TEST_NETNS"))
	if err != nil {
		return err
	}
	defer ns.Close()
	p := &policySink{}
	p.set(sensor.FailState{Closed: true})
	s := New(Options{Cgroup: os.Getenv("ZOYYA_SENSOR_TEST_CGROUP"), Queue: true,
		queue: queueOptions{netns: int(ns.Fd()), own: os.Getenv("ZOYYA_TEST_OWN")}})
	errc := make(chan error, 1)
	go func() { errc <- s.Run(context.Background(), p) }()
	go func() {
		for range time.Tick(200 * time.Millisecond) {
			_ = s.Beat()
		}
	}()
	for end := time.Now().Add(10 * time.Second); !queueRuns(s); time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-errc:
			return err
		default:
		}
		if time.Now().After(end) {
			return fmt.Errorf("the queue did not start: %+v", s.Checks())
		}
	}
	fmt.Println("queued")
	return <-errc
}

// A zoyyad killed with SIGKILL in a strict mode leaves no one to read the
// queue: no new flow passes after it, though nothing cleaned up.
func TestAKilledSensorLeavesAStrictModeHeld(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	own := otherCgroup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=strictqueue", "ZOYYA_SENSOR_TEST_CGROUP="+path,
		fmt.Sprintf("ZOYYA_TEST_NETNS=/proc/%d/ns/net", c.pid), "ZOYYA_TEST_OWN="+strings.TrimPrefix(own, rootCgroup))
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = service.RemoveQueueTable(int(c.netns.Fd())) }()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "queued\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the sensor process said %q: %v", line, err)
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	for range 2 {
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("a connect to %s passed after a strict-mode zoyyad was killed", r.Dst)
		}
	}
}

// A sensor that cannot load at all (here its cgroup does not exist) still
// holds a strict mode: the table goes in before anything else, and stays.
func TestAStrictModeHoldsWhenTheSensorCannotLoad(t *testing.T) {
	_, cg := testCgroup(t)
	c := startFlows(t, cg)
	p := &policySink{}
	p.set(sensor.FailState{Closed: true})
	netns := int(c.netns.Fd())
	s := New(Options{Cgroup: "/sys/fs/cgroup/zoyya-none-" + strconv.Itoa(os.Getpid()), Queue: true,
		queue: queueOptions{netns: netns, own: strings.TrimPrefix(otherCgroup(t), rootCgroup)}})
	defer func() { _, _ = service.RemoveQueueTable(netns) }()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, p) }()
	// A failed check must not leave Run writing tables into the next test.
	ran := true
	defer func() {
		if ran {
			cancel()
			<-errc
		}
	}()
	select {
	case <-s.Armed():
	case err := <-errc:
		ran = false
		t.Fatalf("Run ended before zoyyad was ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("not ready after a failed load")
	}
	if holdingRules(t, netns) == 0 {
		t.Fatal("no holding rule after a sensor that could not load")
	}
	if r := c.try("tcp4"); r.Err == "" {
		t.Fatalf("a connect to %s passed while the sensor could not load", r.Dst)
	}
	cancel()
	ran = false
	if err := <-errc; err == nil {
		t.Fatal("Run started with a cgroup that does not exist")
	}
}

// After a sensor that could not load, zoyyad still serves mode changes, so
// every way back opens: a switch to silent-allow removes the hold and a
// switch back to a strict mode brings it back; a stop with the unit
// disabled removes it; a stop with the unit enabled keeps it.
func TestAStrictModeAfterAFailedLoadStillOpensEveryWayBack(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
	}{
		{"stop, unit disabled", false},
		{"stop, unit enabled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cg := testCgroup(t)
			c := startFlows(t, cg)
			p := &policySink{}
			p.set(sensor.FailState{Closed: true})
			netns := int(c.netns.Fd())
			enabled := tc.enabled
			s := New(Options{Cgroup: "/sys/fs/cgroup/zoyya-none-" + strconv.Itoa(os.Getpid()), Queue: true,
				queue: queueOptions{netns: netns, own: strings.TrimPrefix(otherCgroup(t), rootCgroup),
					enabled: func() bool { return enabled }}})
			defer func() { _, _ = service.RemoveQueueTable(netns) }()
			ctx, cancel := context.WithCancel(context.Background())
			errc := make(chan error, 1)
			go func() { errc <- s.Run(ctx, p) }()
			ran := true
			defer func() {
				if ran {
					cancel()
					<-errc
				}
			}()
			waitRules := func(want bool, what string) {
				t.Helper()
				for end := time.Now().Add(5 * time.Second); (holdingRules(t, netns) > 0) != want; time.Sleep(50 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("%s: holding rules present %v, want %v", what, !want, want)
					}
				}
			}
			waitRules(true, "after the failed load")
			select {
			case <-s.Armed():
			case <-time.After(5 * time.Second):
				t.Fatal("zoyyad is not ready after a failed load: it would not serve the way back")
			}
			p.set(sensor.FailState{})
			waitRules(false, "after the switch to silent-allow")
			if r := c.try("tcp4"); r.Err != "" {
				t.Fatalf("a connect after the switch to silent-allow: %s", r.Err)
			}
			p.set(sensor.FailState{Closed: true})
			waitRules(true, "after the switch back to block-all")
			cancel()
			ran = false
			if err := <-errc; err == nil {
				t.Fatal("Run gave no error for a sensor that could not load")
			}
			waitRules(tc.enabled, "after the stop")
		})
	}
}

// A start into an open mode after a failed load removes a strict table an
// earlier zoyyad left, so an open mode always opens on start.
func TestAnOpenStartAfterAFailedLoadRemovesAStrictModeTable(t *testing.T) {
	_, cg := testCgroup(t)
	c := startFlows(t, cg)
	netns := int(c.netns.Fd())
	own := strings.TrimPrefix(otherCgroup(t), rootCgroup)
	level, id, err := ownCgroup(own)
	if err != nil {
		t.Fatal(err)
	}
	if err := addQueueTable(netns, queueNum, level, id, tableFor(sensor.FailState{Closed: true}, nil)); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = service.RemoveQueueTable(netns) }()
	p := &policySink{} // silent-allow
	s := New(Options{Cgroup: "/sys/fs/cgroup/zoyya-none-" + strconv.Itoa(os.Getpid()), Queue: true,
		queue: queueOptions{netns: netns, own: own}})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, p) }()
	defer func() { cancel(); <-errc }()
	for end := time.Now().Add(5 * time.Second); holdingRules(t, netns) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the strict table of before stayed after an open start")
		}
	}
	if r := c.try("tcp4"); r.Err != "" {
		t.Fatalf("a connect after an open start: %s", r.Err)
	}
}
