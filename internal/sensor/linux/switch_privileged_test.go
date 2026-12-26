//go:build linux && privileged

package linux

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// stallDecider holds each flow until the round ends, so a queue of one
// packet stays full while the test connects. Each flow it is asked about
// is told on seen.
type stallDecider struct {
	mu      sync.Mutex
	release chan struct{}
	seen    chan struct{}
}

func newStall() *stallDecider {
	return &stallDecider{release: make(chan struct{}), seen: make(chan struct{}, 64)}
}

func (d *stallDecider) Decide(sensor.Event) sensor.Decision {
	d.mu.Lock()
	rel := d.release
	d.mu.Unlock()
	select {
	case d.seen <- struct{}{}:
	default:
	}
	select {
	case <-rel:
	case <-time.After(10 * time.Second):
	}
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
}

// endRound lets every held flow go and starts a new hold.
func (d *stallDecider) endRound() {
	d.mu.Lock()
	close(d.release)
	d.release = make(chan struct{})
	d.mu.Unlock()
	for len(d.seen) > 0 {
		<-d.seen
	}
}

// fill sends UDP flows until the decider holds one: only then is the
// queue of one packet full. A flow sent while the table is rewritten can
// miss the queue, so it tries up to 10 times, 50 ms apart.
func fill(t *testing.T, c *flowsClient, d *stallDecider, round int) {
	t.Helper()
	for range 10 {
		c.try("udp4c")
		select {
		case <-d.seen:
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("round %d: no UDP flow reached the queue, so it is not full", round)
}

// intoStrict switches p into the closed fail state f the way zoyyad does:
// the queue is closed before the mode is in force. The interface is spelled
// out so the test builds on v0.4.0 too, which has no CloseFull: there the
// mode alone changes, as v0.4.0's zoyyad does it.
func intoStrict(s *Sensor, p *policySink, f sensor.FailState) {
	if c, ok := any(s).(interface {
		CloseFull(sensor.FailState) func()
	}); ok {
		release := c.CloseFull(f)
		defer release()
	}
	p.set(f)
}

// Right after a switch into a strict mode, a full queue drops: the mode is
// not in force before the queue is. A queue of one packet, a flow that takes
// its place, and a connect at once after the switch; three rounds, so a
// tick of the mode loop that happens to fall between cannot hide the gap.
// The ways back hold: after each round the open mode lets a full queue
// pass again.
func TestAFullQueueDropsFromTheFirstInstantOfAStrictMode(t *testing.T) {
	path, cg := testCgroup(t)
	c := startFlows(t, cg)
	p := &policySink{}
	p.set(sensor.FailState{})
	d := newStall()
	s, _, _ := sinkSensor(t, path, c, otherCgroup(t), d, p, func(o *queueOptions) { o.length = 1 })
	t.Cleanup(d.endRound)
	for round := 1; round <= 3; round++ {
		time.Sleep(2 * fullActionEvery) // the open mode is in the kernel
		intoStrict(s, p, sensor.FailState{Closed: true})
		fill(t, c, d, round)
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("round %d: a connect to %s passed a full queue right after the switch into block-all; queue: %s; %s",
				round, r.Dst, queueProc(c.pid), checkOf(s, queueCheckName).Message)
		}
		// Way back: the open mode reaches the queue, and a full queue
		// passes again.
		d.endRound()
		p.set(sensor.FailState{})
		time.Sleep(2 * fullActionEvery)
		fill(t, c, d, round)
		if r := c.try("tcp4"); r.Err != "" {
			t.Fatalf("round %d: a full queue after the way back to silent-allow: %s; queue: %s", round, r.Err, queueProc(c.pid))
		}
		d.endRound()
	}
}

// queueProc is the kernel's line of the test's queue (queue number,
// peer, packets waiting, copy mode, copy range, dropped, user dropped,
// id sequence), for a failure message.
func queueProc(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/net/netfilter/nfnetlink_queue")
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace(string(b))
}
