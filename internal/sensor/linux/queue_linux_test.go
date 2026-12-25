package linux

import (
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// recordingDrops keeps each drop and each summary it is told of.
type recordingDrops struct {
	mu     sync.Mutex
	evs    []sensor.Event
	decs   []sensor.Decision
	causes []sensor.DropCause
	sums   []sensor.DropSummary
}

func (r *recordingDrops) Dropped(ev sensor.Event, d sensor.Decision, c sensor.DropCause) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs, r.decs, r.causes = append(r.evs, ev), append(r.decs, d), append(r.causes, c)
}

func (r *recordingDrops) DroppedMany(s sensor.DropSummary) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sums = append(r.sums, s)
}

// The drop logger hears of each flow the queue drops, with the event the
// verdict was made on (the flow's destination, no program the join did not
// prove), the decider's decision as it made it, and whether the decider
// dropped it or the fail action did; a flow that passes, or one with no
// readable destination, is not logged.
func TestADroppedFlowIsLoggedWithItsVerdictsEvent(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	r := &recordingDrops{}
	q := &queue{o: queueOptions{drops: r}}
	d := &recordingDecider{v: sensor.Drop}
	dec, ev, decided := verdictOf(d, f, joinResult{Why: joinNoSocket}, 0, sensor.Accept)
	q.logDrop(dec.Verdict, ev, dec, decided)
	dec, ev, decided = verdictOf(d, f, joinResult{Why: joinNoSocket}, decisionDeadline+time.Millisecond, sensor.Drop)
	q.logDrop(dec.Verdict, ev, dec, decided)
	q.logDrop(sensor.Accept, eventOf(f, joinResult{Why: joinNoSocket}), sensor.Decision{}, true)
	q.logDrop(sensor.Drop, eventOf(flow{}, joinResult{Why: joinNoPacket}), sensor.Decision{}, false)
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

// A flood of flows dropped as they came becomes one summary per account
// and cause, with the count and the first and last time, not one entry
// per packet; the next interval starts from none.
func TestAFloodOfDropsIsSummedPerAccountAndCause(t *testing.T) {
	var fl floods
	start := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	flooder, other := uint32(1000), uint32(1001)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 25_000 {
				fl.add(&flooder, sensor.DropOverShare, start.Add(time.Duration(w*25_000+i)*time.Microsecond))
			}
		})
	}
	wg.Wait()
	fl.add(&flooder, sensor.DropQueueFull, start)
	fl.add(&other, sensor.DropQueueFull, start)
	fl.add(nil, sensor.DropQueueFull, start)
	r := &recordingDrops{}
	fl.flush(r)
	if len(r.sums) != 4 {
		t.Fatalf("%d summaries, want 4: %+v", len(r.sums), r.sums)
	}
	got := r.sums[0]
	if got.UID != flooder || !got.UIDKnown || got.Cause != sensor.DropOverShare || got.Count != 100_000 {
		t.Fatalf("flood summary %+v, want uid 1000, over share, 100000", got)
	}
	if got.First.After(start.Add(25_000*time.Microsecond)) || got.Last.Before(start.Add(75_000*time.Microsecond)) {
		t.Fatalf("flood summary from %v to %v", got.First, got.Last)
	}
	if s := r.sums[1]; s.UID != flooder || s.Cause != sensor.DropQueueFull || s.Count != 1 {
		t.Fatalf("second summary %+v", s)
	}
	if s := r.sums[3]; s.UIDKnown || s.Count != 1 {
		t.Fatalf("a drop with no uid: %+v", s)
	}
	r2 := &recordingDrops{}
	fl.flush(r2)
	if len(r2.sums) != 0 {
		t.Fatalf("a second flush gave %+v", r2.sums)
	}
}

// Past floodKeys accounts, the drops of any new one are summed with no
// account, so many uids cannot grow the summaries without bound.
func TestFloodSummariesAreBounded(t *testing.T) {
	var fl floods
	now := time.Now()
	for uid := range uint32(floodKeys + 100) {
		fl.add(&uid, sensor.DropOverShare, now)
	}
	sums := fl.take()
	if len(sums) > floodKeys+1 {
		t.Fatalf("%d summaries, want at most %d", len(sums), floodKeys+1)
	}
	var total uint64
	for _, s := range sums {
		total += s.Count
	}
	if total != floodKeys+100 {
		t.Fatalf("counted %d drops, want %d", total, floodKeys+100)
	}
}

// Only the over-share push is that cause; a full backlog is the queue full.
func TestOverflowCause(t *testing.T) {
	if overflowCause(overShare) != sensor.DropOverShare || overflowCause(fullLanes) != sensor.DropQueueFull {
		t.Fatal("wrong cause")
	}
}
