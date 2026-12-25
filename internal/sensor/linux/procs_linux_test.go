package linux

import (
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// provenJoin is a join that proved the process pid of uid.
func provenJoin(pid, uid uint32) joinResult {
	ev := connect(2, dest4, protoTCP)
	ev.Process, ev.UID = sensor.ProcessKey{PID: pid, Start: 7}, uid
	return joinResult{Why: joinProven, Event: ev}
}

// A process whose flows the decider dropped 64 times in a window has every
// further flow of that window dropped without the decider; another
// process is still decided, and passes.
func TestAProcessPast64DropsIsDroppedWithoutTheDecider(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	d := &recordingDecider{v: sensor.Drop}
	q := &queue{o: queueOptions{decider: d}}
	now := time.Now()
	for i := range 64 {
		o := q.judge(f, provenJoin(10, 1000), 0, sensor.Accept, now)
		if o.v != sensor.Drop || o.summed || !o.decided {
			t.Fatalf("flow %d: %+v, want a drop by the decider", i, o)
		}
	}
	d.asked = nil
	o := q.judge(f, provenJoin(10, 1000), 0, sensor.Accept, now)
	if o.v != sensor.Drop || !o.summed || o.decided || len(d.asked) != 0 {
		t.Fatalf("flow 65: %+v, decider asked %d times; want a summed drop, decider not asked", o, len(d.asked))
	}
	d.v = sensor.Accept
	if o := q.judge(f, provenJoin(11, 1000), 0, sensor.Accept, now); o.v != sensor.Accept || o.summed {
		t.Fatalf("another process: %+v, want it decided and passed", o)
	}
	if o := q.judge(f, provenJoin(10, 1000), 0, sensor.Accept, now.Add(procWindow)); o.v != sensor.Accept || o.summed {
		t.Fatalf("the next window: %+v, want the process decided again", o)
	}
}

// Only a proven process is limited: unknown joins, kernel sockets and
// kernel threads share keys no one process owns, so their drops are never
// counted against one.
func TestOnlyAProvenProcessIsLimited(t *testing.T) {
	unknown := joinResult{Why: joinNoSocket}
	ks := provenJoin(12, 0)
	ks.Event.KernelSocket = true
	kt := provenJoin(13, 0)
	kt.Event.KernelThread = true
	kern := provenJoin(14, 0)
	kern.Why = joinKernel
	for name, res := range map[string]joinResult{"unknown": unknown, "kernel socket": ks, "kernel thread": kt, "kernel join": kern} {
		if _, ok := limitKey(res); ok {
			t.Errorf("%s: limited, want not", name)
		}
	}
	if k, ok := limitKey(provenJoin(15, 0)); !ok || k.PID != 15 {
		t.Errorf("proven: %v %v, want its process", k, ok)
	}
}

// The counts hold at most procKeys processes: a process past them is not
// counted (so decided as before), and the counts already held stay.
func TestProcessCountsAreBounded(t *testing.T) {
	var p procLimit
	now := time.Now()
	for i := range procKeys + 100 {
		for range procDrops {
			p.dropped(sensor.ProcessKey{PID: uint32(i)}, now)
		}
	}
	if len(p.n) != procKeys {
		t.Fatalf("%d processes counted, want %d", len(p.n), procKeys)
	}
	if !p.over(sensor.ProcessKey{PID: 0}, now) {
		t.Fatal("a counted process lost its count")
	}
	if p.over(sensor.ProcessKey{PID: procKeys + 1}, now) {
		t.Fatal("a process past the bound is limited")
	}
	if p.over(sensor.ProcessKey{PID: 0}, now.Add(procWindow)); len(p.n) != 0 {
		t.Fatalf("%d processes held after the window ended, want 0", len(p.n))
	}
}
