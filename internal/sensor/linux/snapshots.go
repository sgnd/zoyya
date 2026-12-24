package linux

import (
	"errors"
	"sync"
	"time"
)

// snapWait bounds the wait for one run of the iterator. A run that takes
// longer gives every caller errSnapTimeout, so the packet is accepted at
// once; while that run is still going, later callers get the same answer
// without waiting.
const snapWait = 100 * time.Millisecond

var (
	errSnapTimeout = errors.New("the kernel socket iterator took too long")
	errSnapPanic   = errors.New("the kernel socket iterator failed")
)

// snapshots runs the kernel's UDP socket iterator for the join, coalesced:
// one run at a time; a caller takes the run in flight only when it started
// at or after the caller's time, else it waits for that run to end and
// takes the next. So every answer comes from a run that started after the
// packet was taken (design, step 7, rule 4).
type snapshots struct {
	run  func() snapshot // one run; Start is set here, before it walks
	wait time.Duration   // snapWait when zero
	mu   sync.Mutex
	cur  *snapRun
}

type snapRun struct {
	start uint64
	until time.Time // callers stop waiting for this run then
	done  chan struct{}
	res   snapshot
}

// after returns a run that started at or after t, or a snapshot whose Err
// says why there is none in time.
func (s *snapshots) after(t uint64, now func() uint64) snapshot {
	wait := s.wait
	if wait == 0 {
		wait = snapWait
	}
	for {
		s.mu.Lock()
		r := s.cur
		if r == nil {
			r = &snapRun{start: now(), until: time.Now().Add(wait), done: make(chan struct{})}
			s.cur = r
			go s.walk(r)
		}
		s.mu.Unlock()
		timer := time.NewTimer(time.Until(r.until))
		select {
		case <-r.done:
			timer.Stop()
		case <-timer.C:
			return snapshot{Err: errSnapTimeout}
		}
		if r.start >= t {
			return r.res
		}
	}
}

// walk does run r on its own goroutine, so a run that blocks holds no
// worker. Its end, also by a panic, frees the slot and wakes the waiters.
func (s *snapshots) walk(r *snapRun) {
	defer func() {
		if recover() != nil {
			r.res = snapshot{Err: errSnapPanic}
		}
		r.res.Start = r.start
		s.mu.Lock()
		s.cur = nil
		s.mu.Unlock()
		close(r.done)
	}()
	r.res = s.run()
}
