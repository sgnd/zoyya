//go:build linux && privileged

// The flood limits by unit and by person, end to end: processes in cgroups
// two levels down (a unit, as systemd's services and user slices are)
// send new UDP flows in the helper's network namespace, where the queue's
// table is.

package linux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/sensor"
)

// sendReply is what the helper nssend says when it ends.
type sendReply struct {
	Sent, Refused int
}

// nsSend joins the network namespace ZOYYA_NETNS, becomes ZOYYA_UID, and
// sends UDP to a new loopback port each time: as fast as it goes for
// ZOYYA_FLOOD_MS milliseconds, or ZOYYA_SENDS times, one each 2 ms (or
// ZOYYA_GAP_MS); with
// ZOYYA_PORTS, to that many ports in turn. It counts the sends the table refused (EPERM).
func nsSend() error {
	// The thread joins the namespace and is never unlocked, so the socket
	// is made in it.
	runtime.LockOSThread()
	ns, err := os.Open(os.Getenv("ZOYYA_NETNS"))
	if err != nil {
		return err
	}
	err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
	_ = ns.Close()
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(os.Getenv("ZOYYA_UID"))
	if err != nil {
		return err
	}
	if err := syscall.Setgid(uid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ports := 50000
	if v := os.Getenv("ZOYYA_PORTS"); v != "" {
		if ports, err = strconv.Atoi(v); err != nil || ports < 1 {
			return fmt.Errorf("ZOYYA_PORTS %q", v)
		}
	}
	var r sendReply
	send := func() {
		to := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 10000 + r.Sent%ports}
		if errors.Is(unix.Sendto(fd, []byte("x"), 0, to), unix.EPERM) {
			r.Refused++
		}
		r.Sent++
	}
	if ms := os.Getenv("ZOYYA_FLOOD_MS"); ms != "" {
		n, err := strconv.Atoi(ms)
		if err != nil {
			return err
		}
		for end := time.Now().Add(time.Duration(n) * time.Millisecond); time.Now().Before(end); {
			send()
		}
	} else {
		n, err := strconv.Atoi(os.Getenv("ZOYYA_SENDS"))
		if err != nil {
			return err
		}
		gap := 2 * time.Millisecond
		if v := os.Getenv("ZOYYA_GAP_MS"); v != "" {
			ms, err := strconv.Atoi(v)
			if err != nil || ms < 1 {
				return fmt.Errorf("ZOYYA_GAP_MS %q", v)
			}
			gap = time.Duration(ms) * time.Millisecond
		}
		for range n {
			send()
			time.Sleep(gap)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

// sender is a running helper nssend.
type sender struct {
	cmd *exec.Cmd
	out strings.Builder
}

// startSend runs the helper nssend as uid in the cgroup cg and the network
// namespace of c, with env set. The test ends it at cleanup if it still
// runs.
func startSend(t *testing.T, c *flowsClient, cg *os.File, uid int, env ...string) *sender {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := &sender{cmd: exec.Command(self, "-test.run=^$")}
	s.cmd.Env = append(withMode("nssend"), append(env,
		"ZOYYA_NETNS=/proc/"+strconv.Itoa(c.pid)+"/ns/net", "ZOYYA_UID="+strconv.Itoa(uid))...)
	s.cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	s.cmd.Stdout = &s.out
	s.cmd.Stderr = os.Stderr
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.cmd.ProcessState == nil {
			_ = s.cmd.Process.Kill()
			_ = s.cmd.Wait()
		}
	})
	return s
}

// wait waits for the helper to end and reads what it said.
func (s *sender) wait(t *testing.T) sendReply {
	t.Helper()
	if err := s.cmd.Wait(); err != nil {
		t.Fatalf("the helper nssend: %v", err)
	}
	var r sendReply
	if err := json.Unmarshal([]byte(s.out.String()), &r); err != nil {
		t.Fatalf("the helper nssend said %q: %v", s.out.String(), err)
	}
	return r
}

// unitCgroup makes the cgroup name below parent: a unit, two levels below
// the root as the test cgroup is one. It is removed when the test ends,
// after the processes started in it later.
func unitCgroup(t *testing.T, parent, name string) *os.File {
	t.Helper()
	p := filepath.Join(parent, name)
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.Close()
		if err := os.Remove(p); err != nil {
			t.Errorf("removing %s: %v", p, err)
		}
	})
	return f
}

// accountsSensor is deciderSensor with accounts naming each uid's person.
func accountsSensor(t *testing.T, path string, c *flowsClient, own string, d sensor.Decider, accounts *account.Table) *Sensor {
	t.Helper()
	j := &joins{got: map[netip.AddrPort][]joinResult{}}
	rel := strings.TrimPrefix(own, rootCgroup)
	s := New(Options{Cgroup: path, Queue: true, Accounts: accounts,
		queue: queueOptions{netns: int(c.netns.Fd()), own: rel, joined: j.add, decider: d}})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, discard{}) }()
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { cancel(); <-errc }) })
	for end := time.Now().Add(10 * time.Second); !queueRuns(s); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the queue did not start: %+v", s.Checks())
		}
	}
	return s
}

// While one root service floods new flows past its limit, another root
// service's new flows are not refused: each unit has its own limit, not
// one budget for uid 0.
func TestAFloodOfOneServiceLeavesTheOtherServices(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	queueSensor(t, path, c, otherCgroup(t))
	loud := unitCgroup(t, path, "loud.service")
	quiet := unitCgroup(t, path, "quiet.service")
	flood := startSend(t, c, loud, 0, "ZOYYA_FLOOD_MS=4000")
	time.Sleep(time.Second) // past the burst
	q := startSend(t, c, quiet, 0, "ZOYYA_SENDS=200").wait(t)
	f := flood.wait(t)
	t.Logf("flooding service: %d sent, %d refused; other service: %d sent, %d refused", f.Sent, f.Refused, q.Sent, q.Refused)
	if f.Refused == 0 {
		t.Fatalf("the flood of %d sends never passed its limit", f.Sent)
	}
	if q.Refused != 0 {
		t.Fatalf("%d of %d new flows of another root service refused during the flood", q.Refused, q.Sent)
	}
}

// One person floods from 20 uids of their /etc/subuid range at once. They
// share one limit and one lane of the queue, so the backlog never fills:
// another account's connect is still decided by the rules (here: dropped),
// not passed undecided, and only the person's own flows are refused.
func TestAFloodOfOnePersonsManyUIDsLeavesOthersDecided(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := accountsSensor(t, path, c, otherCgroup(t), &dropProgram{path: self}, testAccounts(t))
	person := unitCgroup(t, path, "user-1000.slice")
	floods := make([]*sender, 0, 20)
	for i := range 20 {
		floods = append(floods, startSend(t, c, person, 100000+i, "ZOYYA_FLOOD_MS=6000"))
	}
	time.Sleep(2 * time.Second) // the flood fills what it can
	for i := range 3 {
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("connect %d of root went through undecided during the flood", i)
		}
	}
	var sent, refused int
	for _, f := range floods {
		r := f.wait(t)
		sent, refused = sent+r.Sent, refused+r.Refused
	}
	msg := checkOf(s, queueCheckName).Message
	t.Logf("person: %d sent, %d refused; doctor: %s", sent, refused, msg)
	if refused == 0 {
		t.Fatalf("the person's flood of %d sends from 20 uids never passed its limit", sent)
	}
	if strings.Contains(msg, "(workers busy)") && !strings.Contains(msg, " 0 (workers busy)") {
		t.Fatalf("the backlog filled during one person's flood: %q", msg)
	}
}

// udpDropper drops every UDP flow and passes every other one, counting the
// flows it was asked about per process.
type udpDropper struct {
	mu    sync.Mutex
	asked map[uint32]int
}

func (d *udpDropper) Decide(ev sensor.Event) sensor.Decision {
	d.mu.Lock()
	d.asked[ev.Process.PID]++
	d.mu.Unlock()
	if ev.Protocol == protoUDP {
		return sensor.Decision{Verdict: sensor.Drop, By: "rule"}
	}
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
}

func (d *udpDropper) count(pid int) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked[uint32(pid)]
}

// A flood of one process to 80 ports the rules drop, sent again and
// again: each port is decided once, and once the process is past
// procDrops, a port it was denied is dropped without a decision; another
// process is still decided, and its connect passes.
func TestAFloodOfOneProcessIsDroppedPastItsDrops(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	d := &udpDropper{asked: map[uint32]int{}}
	s, _, _ := deciderSensor(t, path, c, otherCgroup(t), d)
	loud := unitCgroup(t, path, "loud.service")
	flood := startSend(t, c, loud, 0, "ZOYYA_SENDS=300", "ZOYYA_PORTS=80")
	pid := flood.cmd.Process.Pid
	f := flood.wait(t)
	time.Sleep(200 * time.Millisecond) // the last verdicts
	asked := d.count(pid)
	if r := c.try("tcp4"); r.Err != "" {
		t.Fatalf("another process's connect after the flood: %s", r.Err)
	}
	t.Logf("flood: %d sent, %d refused before the queue; decided %d; doctor: %s",
		f.Sent, f.Refused, asked, checkOf(s, queueCheckName).Message)
	if asked == 0 {
		t.Fatal("no flow of the flooding process was decided: its process was not proven")
	}
	if asked < 80 {
		t.Fatalf("the flooding process was decided %d times, want each of its 80 ports decided", asked)
	}
	if most := 80 + queueWorkers - 1; asked > most {
		t.Fatalf("the flooding process was decided %d times, want at most %d", asked, most)
	}
	if f.Sent-f.Refused <= procDrops+queueWorkers {
		t.Fatalf("only %d of the flood's flows reached the queue: the limit was not tried", f.Sent-f.Refused)
	}
	if d.count(c.pid) == 0 {
		t.Fatal("the other process's connect was not decided")
	}
}

// slowDecider passes every flow; a flow of the process slow names takes
// 50 ms to decide, as a join that waits on a send does.
type slowDecider struct {
	slow  atomic.Int64
	mu    sync.Mutex
	asked map[uint32]int
}

func (d *slowDecider) Decide(ev sensor.Event) sensor.Decision {
	d.mu.Lock()
	d.asked[ev.Process.PID]++
	d.mu.Unlock()
	if int64(ev.Process.PID) == d.slow.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
}

func (d *slowDecider) count(pid int) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked[uint32(pid)]
}

// One unit sends root's new flows, one each 2 ms (500 a second, far
// above what the queue decides when each decision takes 50 ms), so its
// lane fills: a root service, and a setuid-root helper in a person's
// slice. The flood is paced, not as fast as it goes: a flood as fast as
// it goes also floods the sensor's send events, and then every flow's
// join is unknown, which is not what this test is about. Another root
// service sends 50 new flows, one each 20 ms, within the share of the
// workers it gets in turn; they are neither dropped nor left undecided:
// each unit of root has its own lane, and the queue says it placed root's
// flows by unit (the labels reached it).
func TestASlowFloodOfOneRootUnitLeavesAnotherRootServiceDecided(t *testing.T) {
	for _, unit := range []string{"loud.service", "user-1000.slice"} {
		t.Run(unit, func(t *testing.T) {
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			d := &slowDecider{asked: map[uint32]int{}}
			s, _, _ := deciderSensor(t, path, c, otherCgroup(t), d)
			loud := unitCgroup(t, path, unit)
			quiet := unitCgroup(t, path, "quiet.service")
			flood := startSend(t, c, loud, 0, "ZOYYA_SENDS=2000")
			d.slow.Store(int64(flood.cmd.Process.Pid))
			time.Sleep(time.Second) // the flood fills its lane
			qs := startSend(t, c, quiet, 0, "ZOYYA_SENDS=50", "ZOYYA_GAP_MS=20")
			q := qs.wait(t)
			f := flood.wait(t)
			time.Sleep(200 * time.Millisecond) // the last verdicts
			decided := d.count(qs.cmd.Process.Pid)
			msg := checkOf(s, queueCheckName).Message
			t.Logf("flood: %d sent, %d refused, %d decided; other service: %d sent, %d refused, %d decided; doctor: %s",
				f.Sent, f.Refused, d.count(flood.cmd.Process.Pid), q.Sent, q.Refused, decided, msg)
			// A queue drop does not fail the send (the verdict comes after
			// it), so the drops are read from doctor.
			if strings.Contains(msg, "share one lane of the queue") {
				// A kernel without conntrack labels: root's one lane, as
				// v0.4.0; TestWithoutLabelsRootSharesOneLaneAndTheQueueRuns
				// covers it.
				t.Skipf("the kernel has no lanes for root's services: %s", msg)
			}
			if !strings.Contains(msg, "held its share of the queue: ") {
				t.Fatalf("no flow was dropped past its lane's share: the flood's lane never filled: %q", msg)
			}
			if q.Refused != 0 {
				t.Fatalf("%d of %d new flows of another root service refused during the flood", q.Refused, q.Sent)
			}
			// A join can miss a flow for reasons of its own (no socket
			// seen yet: about 2 of 50 on a 6.8 kernel); with one lane for
			// root the other service had 3 to 8 of 50 decided.
			if decided < q.Sent*9/10 {
				t.Fatalf("%d of %d new flows of another root service decided during the flood", decided, q.Sent)
			}
			if !strings.Contains(msg, "root's flows in their unit's lane: ") {
				t.Fatalf("the queue placed no root flow by its unit: %q", msg)
			}
		})
	}
}

// On a kernel without conntrack labels, or without conntrack for the
// queue, the queue still runs, in an open and in a strict mode, with one
// lane for root as v0.4.0 had: root's flows are decided, none is placed
// by its unit, and doctor names what the kernel lacks.
func TestWithoutLabelsRootSharesOneLaneAndTheQueueRuns(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tweak  func(*queueOptions)
		lacks  string
		closed bool
	}{
		{"no labels, open", func(o *queueOptions) { o.noLabels = true }, "CONFIG_NF_CONNTRACK_LABELS", false},
		{"no labels, strict", func(o *queueOptions) { o.noLabels = true }, "CONFIG_NF_CONNTRACK_LABELS", true},
		{"no conntrack, open", func(o *queueOptions) { o.noConntrack = true }, "conntrack for the queue", false},
		{"no conntrack, strict", func(o *queueOptions) { o.noConntrack = true }, "conntrack for the queue", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, cg := testCgroup(t)
			c := startFlows(t, cg)
			d := &slowDecider{asked: map[uint32]int{}}
			p := &policySink{}
			p.set(sensor.FailState{Closed: tc.closed})
			s, _, _ := sinkSensor(t, path, c, otherCgroup(t), d, p, tc.tweak)
			svc := unitCgroup(t, path, "svc.service")
			snd := startSend(t, c, svc, 0, "ZOYYA_SENDS=50", "ZOYYA_GAP_MS=10")
			r := snd.wait(t)
			time.Sleep(200 * time.Millisecond) // the last verdicts
			decided := d.count(snd.cmd.Process.Pid)
			msg := checkOf(s, queueCheckName).Message
			t.Logf("%d sent, %d decided; doctor: %s", r.Sent, decided, msg)
			// On a kernel without conntrack for the queue (the CI kernels)
			// the labels are never tried: that is the cause there.
			if !strings.Contains(msg, "share one lane of the queue: the kernel lacks "+tc.lacks) &&
				!strings.Contains(msg, "share one lane of the queue: the kernel lacks conntrack for the queue") {
				t.Fatalf("doctor does not name what the kernel lacks: %q", msg)
			}
			if strings.Contains(msg, "in their unit's lane") {
				t.Fatalf("root's flows placed by unit: %q", msg)
			}
			if decided < r.Sent*9/10 {
				t.Fatalf("%d of %d root flows decided", decided, r.Sent)
			}
		})
	}
}
