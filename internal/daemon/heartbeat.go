package daemon

import "time"

// BeatEvery is the least time between two beats of a Heartbeat: a busy
// decision loop passes far more often than the kernel or systemd need to
// hear of it.
const BeatEvery = 100 * time.Millisecond

// Heartbeat tells that zoyyad's decision loop runs: to the sensor's kernel
// part, whose fail state starts 3 seconds after the last beat, and to
// systemd's watchdog, which restarts zoyyad 10 seconds after it.
// Observer.Run calls Beat after each pass, and nothing else calls it: there
// is no ticker of its own, so a decision loop that is stuck stops both
// while every other goroutine of zoyyad still runs. For that reason it is
// used by one goroutine only, and has no lock.
type Heartbeat struct {
	// Write writes the heartbeat into the sensor's kernel part; nil: the
	// sensor has none.
	Write func() error
	// Ping sends systemd WATCHDOG=1; nil: the unit has no watchdog.
	Ping func() error
	// Every is the least time between two beats; 0: every pass.
	Every time.Duration

	last time.Time
}

// Beat writes the heartbeat and pings the watchdog, unless the last beat
// was less than Every before now. A failed write skips the ping, so a
// sensor that cannot hold its mode (a queue that ended in a strict mode)
// has systemd restart zoyyad. Nothing is retried here: the next pass beats
// again, and while none succeeds the kernel and systemd take zoyyad for
// gone, as they should.
func (h *Heartbeat) Beat(now time.Time) {
	if since := now.Sub(h.last); !h.last.IsZero() && since >= 0 && since < h.Every {
		return
	}
	h.last = now
	if h.Write != nil && h.Write() != nil {
		return
	}
	if h.Ping != nil {
		_ = h.Ping()
	}
}
