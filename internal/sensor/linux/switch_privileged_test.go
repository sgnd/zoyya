//go:build linux && privileged

package linux

import (
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// stallDecider holds each flow for a second before it lets it pass, so a
// queue of one packet stays full while the test connects.
type stallDecider struct{}

func (stallDecider) Decide(sensor.Event) sensor.Decision {
	time.Sleep(time.Second)
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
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
	s, _, _ := sinkSensor(t, path, c, otherCgroup(t), stallDecider{}, p, func(o *queueOptions) { o.length = 1 })
	for round := range 3 {
		time.Sleep(2 * fullActionEvery) // the open mode is in the kernel
		intoStrict(s, p, sensor.FailState{Closed: true})
		c.try("udp4c") // takes the one place, held by the decider
		if r := c.try("tcp4"); r.Err == "" {
			t.Fatalf("round %d: a connect to %s passed a full queue right after the switch into block-all", round+1, r.Dst)
		}
		// Way back: the open mode reaches the queue, and a full queue
		// passes again.
		p.set(sensor.FailState{})
		time.Sleep(2*fullActionEvery + 2*time.Second) // the held flows are answered
		c.try("udp4c")
		if r := c.try("tcp4"); r.Err != "" {
			t.Fatalf("round %d: a full queue after the way back to silent-allow: %s", round+1, r.Err)
		}
	}
}
