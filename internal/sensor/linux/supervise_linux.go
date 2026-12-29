package linux

import (
	"context"
	"fmt"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// queueRestarts is how often a queue that ended is started again before
// the sensor gives up on it; queueRestartWait is the wait before each.
const (
	queueRestarts    = 3
	queueRestartWait = time.Second
)

// superviseQueue runs the queue until ctx ends. A queue that ran and then
// ended (a reader error) is logged with its error and the mode's fail
// state, and started again up to its restarts. From its end until it runs
// again queueDown is set: in a strict mode the drop state is written before
// its table goes, Beat keeps writing it and fails, so the watchdog is not
// pinged, and the queue's doctor line fails, so status says degraded. When
// the restarts are spent it stays so, and systemd restarts zoyyad. A queue
// that never ran (the kernel lacks a part) is not restarted: its doctor
// line says why, and the sensor runs without it, as before.
//
// run is runQueue; a test gives its own.
func (s *Sensor) superviseQueue(ctx context.Context, o queueOptions, run func(context.Context, queueOptions) error) {
	restarts := o.restarts
	if restarts == 0 {
		restarts = queueRestarts
	}
	ran := false
	o.ready = func() {
		ran = true
		s.queueDown.Store(false)
		s.arm()
	}
	o.down = func() {
		s.queueDown.Store(true)
		if err := s.writeDrop(); err != nil {
			s.logf("zoyyad: queue: writing the drop state: %v", err)
		}
	}
	for try := 0; ; try++ {
		err := run(ctx, o)
		if !ran {
			// It never ran (the kernel lacks a part). In a strict mode the
			// table of the start stays and holds, and the queue's line
			// fails; in an open mode it goes, and the sensor runs without
			// a queue, as before.
			f := s.failState()
			s.logf("zoyyad: queue: it did not start: %v; fail state %s", err, failName(f))
			s.queueAbsent.Store(true)
			if !f.Closed {
				_, _ = service.RemoveQueueTable(o.netns)
				return
			}
			if err := s.writeDrop(); err != nil {
				s.logf("zoyyad: queue: writing the drop state: %v", err)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		f := s.failState()
		s.logf("zoyyad: queue: it ended: %v; fail state %s", err, failName(f))
		if try >= restarts {
			s.logf("zoyyad: queue: not started again after %d restarts; %s", max(restarts, 0), downEffect(f))
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(queueRestartWait):
		}
		s.logf("zoyyad: queue: starting it again (%d of %d)", try+1, restarts)
	}
}

// holdAtStart writes the queue's table of a strict mode before anything
// is attached or beats: with no reader yet it drops every new flow but the
// allow list. The queue writes it again once it listens; a queue that
// never runs takes it away (superviseQueue).
//
// It tells whether it wrote the table.
func (s *Sensor) holdAtStart() bool {
	f := s.failState()
	if s.queue == nil || !f.Closed {
		return false
	}
	num := s.queue.num
	if num == 0 {
		num = queueNum
	}
	level, id, err := ownCgroup(s.queue.own)
	if err == nil {
		err = addQueueTable(s.queue.netns, num, level, id, tableFor(f, s.failResolvers()))
	}
	if err != nil {
		s.logf("zoyyad: queue: holding the strict mode at start: %v", err)
		return false
	}
	return true
}

// loadFailed records that the sensor, and so the queue, does not run, for
// the queue's doctor line: it fails in a strict mode (downCheck), so
// status says degraded.
func (s *Sensor) loadFailed(err error) {
	s.queueStats.stop(fmt.Errorf("the sensor does not run: %w", err))
}

// holdStep is what followAfterFailure does with the table on one tick.
type holdStep uint8

const (
	holdNothing holdStep = iota
	holdWrite            // a strict mode and no table: write it
	holdRemove           // an open mode and a table: remove it
)

// holdStepFor is the step for a table that is held or not, in the fail
// state f.
func holdStepFor(held bool, f sensor.FailState) holdStep {
	switch {
	case f.Closed && !held:
		return holdWrite
	case !f.Closed && held:
		return holdRemove
	}
	return holdNothing
}

// followAfterFailure keeps the queue's table at the mode in force after
// the sensor failed, until ctx ends: written for a strict mode, removed for
// an open one. It closes Armed after its first step. At the end it does what a queue's end does: the table stays
// for a strict mode while the unit is enabled, and goes otherwise.
func (s *Sensor) followAfterFailure(ctx context.Context) {
	// The first tick sets the table to the mode whatever it holds: a strict
	// mode's table is written again as a whole, and an open mode removes a
	// strict table an earlier zoyyad left.
	held := !s.failState().Closed
	tk := time.NewTicker(fullActionEvery)
	defer tk.Stop()
	for {
		switch holdStepFor(held, s.failState()) {
		case holdWrite:
			held = s.holdAtStart()
		case holdRemove:
			if _, err := service.RemoveQueueTable(s.queue.netns); err != nil {
				s.logf("zoyyad: queue: removing the table for an open mode: %v", err)
			} else {
				held = false
			}
		}
		// Ready only once the first step is done: a table read before it
		// could meet the first tick's rewrite.
		s.arm()
		select {
		case <-ctx.Done():
			enabled := func() bool { return unitEnabled(s.logf) }
			if s.queue.enabled != nil {
				enabled = s.queue.enabled
			}
			if !keepTable(s.failState(), false, enabled) {
				_, _ = service.RemoveQueueTable(s.queue.netns)
			}
			return
		case <-tk.C:
		}
	}
}

func (s *Sensor) logf(format string, args ...any) {
	fmt.Fprintf(s.log, format+"\n", args...)
}

// failName names the fail state f for the journal.
func failName(f sensor.FailState) string {
	if !f.Closed {
		return "open"
	}
	return fmt.Sprintf("closed (allow-dns %v, allow-localhost %v)", f.AllowDNS, f.AllowLocalhost)
}

// downEffect says what a queue that stays down does in the fail state f.
func downEffect(f sensor.FailState) string {
	if f.Closed {
		return "the fail map holds the drop state, and the heartbeat stops so systemd restarts zoyyad"
	}
	return "new flows pass undecided, as the open mode fails"
}

// downCheck is the queue's doctor line c: in a strict mode it fails while
// no queue runs, whether one ended (down) or none started (c is not OK),
// since the mode is then held by the kernel alone, not enforced by rules.
func downCheck(c sensor.Check, down bool, f sensor.FailState) sensor.Check {
	if !f.Closed || (!down && c.Status == sensor.OK) {
		return c
	}
	if !down {
		return sensor.Check{Name: c.Name, Status: sensor.Fail,
			Message: "the queue does not run, so the rules do not decide flows in this strict mode; the table of the start, where the kernel took it, and the fail map drop new flows but the allow list: " + c.Message,
			Fix:     "zoyya doctor names what the kernel lacks; zoyya service read shows why the queue did not start"}
	}
	return sensor.Check{Name: c.Name, Status: sensor.Fail,
		Message: "the queue ended, so the strict mode drops every new flow but its allow list until the queue runs again: " + c.Message,
		Fix:     "zoyya service read shows why it ended; sudo systemctl restart zoyyad starts it again"}
}
