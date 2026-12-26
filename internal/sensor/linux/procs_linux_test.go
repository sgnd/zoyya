package linux

import (
	"net/netip"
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

// to is a flow from local4 to the TCP port of 192.0.2.1.
func to(port uint16) flow {
	return flow{Src: local4, Dst: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port), Proto: protoTCP}
}

// portDecider drops the flows to the ports in deny and passes the rest.
type portDecider struct {
	deny  map[uint16]bool
	asked int
}

func (d *portDecider) Decide(ev sensor.Event) sensor.Decision {
	d.asked++
	if d.deny[ev.Port] {
		return sensor.Decision{Verdict: sensor.Drop, By: "rule"}
	}
	return sensor.Decision{Verdict: sensor.Accept, By: "mode"}
}

// A process the decider dropped 64 times in a window has its further flows
// to a destination it was denied in that window dropped without the
// decider; another process to that destination is still decided, and so
// is the process again in the next window.
func TestAProcessPast64DropsIsDroppedWithoutTheDecider(t *testing.T) {
	d := &portDecider{deny: map[uint16]bool{}}
	for p := range uint16(100) {
		d.deny[1000+p] = true
	}
	q := &queue{o: queueOptions{decider: d}}
	now := time.Now()
	for i := range uint16(64) {
		o := q.judge(to(1000+i), provenJoin(10, 1000), 0, sensor.Accept, now)
		if o.v != sensor.Drop || o.summed || !o.decided {
			t.Fatalf("flow %d: %+v, want a drop by the decider", i, o)
		}
	}
	d.asked = 0
	o := q.judge(to(1000), provenJoin(10, 1000), 0, sensor.Accept, now)
	if o.v != sensor.Drop || !o.summed || o.decided || d.asked != 0 {
		t.Fatalf("flow 65: %+v, decider asked %d times; want a summed drop, decider not asked", o, d.asked)
	}
	if o := q.judge(to(1000), provenJoin(11, 1000), 0, sensor.Accept, now); o.summed || !o.decided {
		t.Fatalf("another process: %+v, want it decided", o)
	}
	if o := q.judge(to(1000), provenJoin(10, 1000), 0, sensor.Accept, now.Add(procWindow)); o.summed || !o.decided {
		t.Fatalf("the next window: %+v, want the process decided again", o)
	}
}

// Past its 64 drops, a process still reaches an allowed host, and a new
// destination is decided, so a strict mode still drops what no rule allows.
func TestAProcessPastItsDropsStillReachesAnAllowedHost(t *testing.T) {
	d := &portDecider{deny: map[uint16]bool{}}
	for p := range uint16(100) {
		d.deny[1000+p] = true
	}
	q := &queue{o: queueOptions{decider: d}}
	now := time.Now()
	for i := range uint16(80) {
		q.judge(to(1000+i), provenJoin(10, 1000), 0, sensor.Accept, now)
	}
	if o := q.judge(to(443), provenJoin(10, 1000), 0, sensor.Accept, now); o.v != sensor.Accept || o.summed {
		t.Fatalf("an allowed host: %+v, want it decided and passed", o)
	}
	if o := q.judge(to(1090), provenJoin(10, 1000), 0, sensor.Accept, now); o.v != sensor.Drop || !o.decided {
		t.Fatalf("a new denied host: %+v, want it decided and dropped", o)
	}
	strict := &queue{o: queueOptions{decider: nil}}
	for i := range uint16(64) {
		strict.judge(to(2000+i), provenJoin(10, 1000), 0, sensor.Drop, now)
	}
	if o := strict.judge(to(443), provenJoin(10, 1000), 0, sensor.Drop, now); o.v != sensor.Drop || o.summed {
		t.Fatalf("strict, no rule: %+v, want the mode's drop, not a summed one", o)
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

// The counts hold at most procKeys processes and procPairs denied
// destinations: past them nothing new is counted (so decided as before),
// and what is held stays until the window ends.
func TestProcessCountsAreBounded(t *testing.T) {
	var p procLimit
	now := time.Now()
	dst := func(i int) procDest {
		return procDest{addr: netip.AddrFrom4([4]byte{192, 0, 2, 1}), port: uint16(i), proto: protoTCP}
	}
	for i := range procKeys + 100 {
		for j := range procDrops {
			p.dropped(sensor.ProcessKey{PID: uint32(i)}, dst(j), now)
		}
	}
	if len(p.n) != procKeys || len(p.denied) != procPairs {
		t.Fatalf("%d processes, %d pairs held, want %d, %d", len(p.n), len(p.denied), procKeys, procPairs)
	}
	if !p.over(sensor.ProcessKey{PID: 0}, dst(0), now) {
		t.Fatal("a counted process lost its denied destination")
	}
	if p.over(sensor.ProcessKey{PID: procKeys + 1}, dst(0), now) {
		t.Fatal("a process past the bound is limited")
	}
	if p.over(sensor.ProcessKey{PID: 0}, dst(0), now.Add(procWindow)); len(p.n) != 0 || len(p.denied) != 0 {
		t.Fatalf("%d processes, %d pairs held after the window ended, want 0", len(p.n), len(p.denied))
	}
}
