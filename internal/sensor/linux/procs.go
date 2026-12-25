package linux

import (
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The drops of one process (design, section 7, "Packets held per
// process"): a process whose flows were dropped procDrops times in one
// window has its further flows of that window dropped at once, in every
// mode, without asking the decider, so a program the rules hold back
// cannot keep the workers busy; other processes are still decided.
const (
	// procDrops is how many drops of one process a window decides.
	procDrops = 64
	// procWindow is how long a window lasts; every count starts again
	// from none when it ends.
	procWindow = 10 * time.Second
	// procKeys bounds the processes counted in one window; a process past
	// it is not counted, so it is decided as before.
	procKeys = 4096
)

// procLimit counts the drops of each process in the current window. Its
// zero value is ready. The workers check and count apart, so at most
// queueWorkers-1 more drops than procDrops may be decided in a window.
type procLimit struct {
	mu    sync.Mutex
	start time.Time
	n     map[sensor.ProcessKey]int
}

// roll starts a new window at now when the current one has ended. The
// caller holds p.mu.
func (p *procLimit) roll(now time.Time) {
	if p.n == nil || now.Sub(p.start) >= procWindow || now.Before(p.start) {
		p.start, p.n = now, make(map[sensor.ProcessKey]int)
	}
}

// over tells whether k was dropped procDrops times in the window of now.
func (p *procLimit) over(k sensor.ProcessKey, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.roll(now)
	return p.n[k] >= procDrops
}

// dropped counts one drop of k at now.
func (p *procLimit) dropped(k sensor.ProcessKey, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.roll(now)
	if _, ok := p.n[k]; !ok && len(p.n) >= procKeys {
		return
	}
	p.n[k]++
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
