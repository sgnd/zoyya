//go:build linux && privileged

package linux

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/sensor"
)

// dropDecider holds the first flow until release is closed, and drops every
// flow, as block-all does.
type dropDecider struct {
	first   atomic.Bool
	held    chan struct{}
	release chan struct{}
	asked   atomic.Int64
}

func (d *dropDecider) Decide(sensor.Event) sensor.Decision {
	d.asked.Add(1)
	if d.first.CompareAndSwap(false, true) {
		close(d.held)
		select {
		case <-d.release:
		case <-time.After(10 * time.Second):
		}
	}
	return sensor.Decision{Verdict: sensor.Drop, By: "mode"}
}

// waiting is how many packets the kernel holds for the test's queue, as its
// line in /proc says; "" when there is no queue.
func waiting(pid int) string {
	if f := strings.Fields(queueProc(pid)); len(f) > 2 {
		return f[2]
	}
	return ""
}

// The queue follows a mode change with a flow in hand: the table is written
// again while the decider holds the flow, the kernel lets go of the packet,
// and the verdict that comes after finds none. The queue runs on, and TCP's
// next SYN is decided as the first was. The fail state after the change is
// the open one, as in a mode that waits for its confirmation.
func TestTheQueueFollowsTheModeWithAFlowInHand(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	p := &policySink{}
	p.set(sensor.FailState{Closed: true})
	d := &dropDecider{held: make(chan struct{}), release: make(chan struct{})}
	s, _, _ := sinkSensor(t, path, c, otherCgroup(t), d, p)
	if r := c.try("tcp4bg"); r.Err != "" {
		t.Fatal(r.Err)
	}
	select {
	case <-d.held:
	case <-time.After(5 * time.Second):
		t.Fatal("the decider got no flow")
	}
	if n := waiting(c.pid); n == "0" || n == "" {
		t.Fatalf("the kernel holds %q packets while the decider has one", n)
	}
	// The SYN goes again after about 1 s, so the change has to come before.
	p.set(sensor.FailState{})
	for end := time.Now().Add(3 * time.Second); waiting(c.pid) != "0"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the kernel still holds the packet after the table was written again; queue: %s", queueProc(c.pid))
		}
	}
	asked := d.asked.Load()
	close(d.release)
	down := false
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !tableIn(t, c.netns) || !queueRuns(s) {
			down = true
			break
		}
	}
	r := c.try("tcp4wait")
	if down {
		t.Errorf("the queue did not run on: %s", checkOf(s, queueCheckName).Message)
	}
	if r.Err == "" {
		t.Errorf("a connect every flow of which is dropped went through to %s", r.Dst)
	}
	if n := d.asked.Load(); n <= asked {
		t.Errorf("the decider was asked %d times, want more than %d: the next SYN did not reach it", n, asked)
	}
}

// The kernel's answers to a verdict it cannot use tell a packet that is no
// longer held (ENOENT) from a queue that is not bound (ENODEV) or bound to
// another socket (EPERM).
func TestTheKernelTellsAPacketGoneFromAQueueGone(t *testing.T) {
	_, cg := testCgroup(t)
	c := startFlows(t, cg)
	open := func() *nfqueue.Nfqueue {
		nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: queueNum, NetNS: int(c.netns.Fd()), MaxPacketLen: queueCopy,
			Copymode: nfqueue.NfQnlCopyPacket, WriteTimeout: verdictTimeout})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = nf.Close() })
		return nf
	}
	// answer sends a verdict for a packet nobody holds on a socket that did
	// not bind the queue, and reads what the kernel says.
	answer := func(nf *nfqueue.Nfqueue) error {
		if err := nf.SetVerdict(1<<30, nfqueue.NfDrop); err != nil {
			t.Fatal(err)
		}
		if err := nf.Con.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		_, err := nf.Con.Receive()
		return err
	}
	if err := answer(open()); !errors.Is(err, unix.ENODEV) {
		t.Errorf("no queue bound: %v, want ENODEV", err)
	}
	bound := open()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 8)
	if err := bound.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(err error) int {
		if ctx.Err() != nil {
			return 1
		}
		errs <- err
		return 0
	}); err != nil {
		t.Fatal(err)
	}
	if err := answer(open()); !errors.Is(err, unix.EPERM) {
		t.Errorf("bound to another socket: %v, want EPERM", err)
	}
	if err := bound.SetVerdict(1<<30, nfqueue.NfDrop); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errs:
		if !errors.Is(err, unix.ENOENT) {
			t.Errorf("no such packet: %v, want ENOENT", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("no answer to a verdict for a packet that is not held")
	}
}
