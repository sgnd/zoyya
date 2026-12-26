package linux

import (
	"net/netip"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The drops of one process (README, the sensor section): a process whose
// flows were dropped procDrops times in one window has its further flows
// of that window to a destination it was already denied in it dropped at
// once, in every mode, without asking the decider again, so a program the
// rules hold back cannot keep the workers busy. Its flows to any other
// destination are still decided, so an allowed host stays reachable and a
// strict mode still drops what no rule allows; other processes are decided
// as before.
const (
	// procDrops is how many drops of one process a window decides before
	// its denied destinations are dropped at once.
	procDrops = 64
	// procWindow is how long a window lasts; every count starts again
	// from none when it ends.
	procWindow = 10 * time.Second
	// procKeys bounds the processes counted in one window; a process past
	// it is not counted, so it is decided as before.
	procKeys = 4096
	// procPairs bounds the process and destination pairs denied in one
	// window; a pair past it is not kept, so it is decided as before.
	procPairs = 16384
)

// procDest is one destination of a flow: address, port and protocol.
type procDest struct {
	addr  netip.Addr
	port  uint16
	proto uint8
}

// destOf is the destination of f.
func destOf(f flow) procDest {
	return procDest{addr: f.Dst.Addr().Unmap(), port: f.Dst.Port(), proto: f.Proto}
}

// procPair is one process and one destination it was denied.
type procPair struct {
	proc sensor.ProcessKey
	dst  procDest
}

// procLimit counts the drops of each process in the current window, and
// keeps the destinations each was denied. Its zero value is ready. The
// workers check and count apart, so at most queueWorkers-1 more drops
// than procDrops may be decided in a window.
type procLimit struct {
	mu     sync.Mutex
	start  time.Time
	n      map[sensor.ProcessKey]int
	denied map[procPair]struct{}
}

// roll starts a new window at now when the current one has ended. The
// caller holds p.mu.
func (p *procLimit) roll(now time.Time) {
	if p.n == nil || now.Sub(p.start) >= procWindow || now.Before(p.start) {
		p.start, p.n, p.denied = now, make(map[sensor.ProcessKey]int), make(map[procPair]struct{})
	}
}

// over tells whether k was dropped procDrops times in the window of now
// and was denied d in it.
func (p *procLimit) over(k sensor.ProcessKey, d procDest, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.roll(now)
	if p.n[k] < procDrops {
		return false
	}
	_, ok := p.denied[procPair{k, d}]
	return ok
}

// dropped counts one drop of k to d at now.
func (p *procLimit) dropped(k sensor.ProcessKey, d procDest, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.roll(now)
	if _, ok := p.n[k]; !ok && len(p.n) >= procKeys {
		return
	}
	p.n[k]++
	if len(p.denied) < procPairs {
		p.denied[procPair{k, d}] = struct{}{}
	}
}

// limitKey is the process a join proved, whose drops are counted; false
// for any other join (unknown, kernel sockets and threads), whose process
// key no one program owns.
func limitKey(res joinResult) (sensor.ProcessKey, bool) {
	if res.Why != joinProven || res.Event.KernelSocket || res.Event.KernelThread {
		return sensor.ProcessKey{}, false
	}
	return res.Event.Process, true
}
