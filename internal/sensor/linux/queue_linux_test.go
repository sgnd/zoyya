package linux

import (
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// recordingDrops keeps each drop it is told of.
type recordingDrops struct {
	evs    []sensor.Event
	causes []sensor.DropCause
}

func (r *recordingDrops) Dropped(ev sensor.Event, c sensor.DropCause) {
	r.evs, r.causes = append(r.evs, ev), append(r.causes, c)
}

// The drop logger hears of each flow the queue drops, with the event the
// verdict was made on (the flow's destination, no program the join did not
// prove) and whether the decider dropped it or the fail action did; a flow
// that passes, or one with no readable destination, is not logged.
func TestADroppedFlowIsLoggedWithItsVerdictsEvent(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	r := &recordingDrops{}
	q := &queue{o: queueOptions{drops: r}}
	d := &recordingDecider{v: sensor.Drop}
	v, ev, decided := verdictOf(d, f, joinResult{Why: joinNoSocket}, 0, sensor.Accept)
	q.logDrop(v, ev, decided)
	v, ev, decided = verdictOf(d, f, joinResult{Why: joinNoSocket}, decisionDeadline+time.Millisecond, sensor.Drop)
	q.logDrop(v, ev, decided)
	q.logDrop(sensor.Accept, eventOf(f, joinResult{Why: joinNoSocket}), true)
	q.logDrop(sensor.Drop, eventOf(flow{}, joinResult{Why: joinNoPacket}), false)
	if len(r.evs) != 2 {
		t.Fatalf("%d drops logged, want 2: %+v", len(r.evs), r.evs)
	}
	if r.causes[0] != sensor.DropDecided || r.causes[1] != sensor.DropFail {
		t.Fatalf("causes %v, want decided then fail", r.causes)
	}
	for _, got := range r.evs {
		if got.IP != dest4.Addr() || got.Port != dest4.Port() || got.Program.Why == sensor.WhyProven {
			t.Fatalf("logged %+v, want the flow's destination and no program", got)
		}
	}
}
