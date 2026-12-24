package linux

import "sync"

// snapshots runs the kernel's UDP socket iterator for the join, coalesced:
// one run at a time; a caller takes the run in flight only when it started
// at or after the caller's time, else it waits for that run to end and
// takes the next. So every answer comes from a run that started after the
// packet was taken (design, step 7, rule 4).
type snapshots struct {
	run func() snapshot // one run; Start is set here, before it walks
	mu  sync.Mutex
	cur *snapRun
}

type snapRun struct {
	start uint64
	done  chan struct{}
	res   snapshot
}

// after returns a run that started at or after t.
func (s *snapshots) after(t uint64, now func() uint64) snapshot {
	for {
		s.mu.Lock()
		r := s.cur
		if r == nil {
			r = &snapRun{start: now(), done: make(chan struct{})}
			s.cur = r
			s.mu.Unlock()
			r.res = s.run()
			r.res.Start = r.start
			s.mu.Lock()
			s.cur = nil
			s.mu.Unlock()
			close(r.done)
			return r.res
		}
		s.mu.Unlock()
		<-r.done
		if r.start >= t {
			return r.res
		}
	}
}
