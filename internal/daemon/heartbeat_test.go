//go:build linux || darwin

package daemon

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// A beat writes and pings at most once per Every; a clock that went back
// beats again at once.
func TestHeartbeatBeatsAtMostOncePerEvery(t *testing.T) {
	var writes, pings int
	h := &Heartbeat{Write: func() error { writes++; return nil }, Ping: func() error { pings++; return nil }, Every: 100 * time.Millisecond}
	t0 := time.Unix(1000, 0)
	for _, at := range []time.Duration{0, 10 * time.Millisecond, 99 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond,
		-time.Second} {
		h.Beat(t0.Add(at))
	}
	if writes != 3 || pings != 3 {
		t.Fatalf("%d writes, %d pings; want 3 each: at 0, at 100 ms, and after the clock went back", writes, pings)
	}
	(&Heartbeat{}).Beat(t0) // nothing to write or ping: no panic
}

// beats counts the writes and pings of a Heartbeat that beats on every
// pass, as the kernel and systemd would see them.
type beats struct{ writes, pings atomic.Int64 }

func (b *beats) heartbeat() *Heartbeat {
	return &Heartbeat{
		Write: func() error { b.writes.Add(1); return nil },
		Ping:  func() error { b.pings.Add(1); return nil },
	}
}

// waitBeats waits until b counts more than n writes and pings.
func waitBeats(t *testing.T, b *beats, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.writes.Load() <= n || b.pings.Load() <= n {
		if time.Now().After(deadline) {
			t.Fatalf("%d writes, %d pings; want more than %d", b.writes.Load(), b.pings.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// The decision loop beats on its idle ticks with nothing to decide. When it
// is stuck (here: the rules it needs never come back, while it holds the
// table of waiting rows) the heartbeat and the watchdog's ping stop, though
// the sensor's goroutine, the log and every other goroutine still run:
// nothing but the loop beats. Once it runs again, so do they.
func TestAStuckDecisionLoopStopsTheHeartbeatAndTheWatchdog(t *testing.T) {
	const idle = 5 * time.Millisecond
	st, _ := openLog(t)
	release := make(chan struct{})
	var stuck atomic.Bool
	allow := rulesFrom(t, allowAllowed)
	o := &Observer{Log: st, idle: idle, Rules: func() (*rules.Matcher, rules.Query) {
		if stuck.Load() {
			<-release
		}
		return allow()
	}}
	b := &beats{}
	o.Beat = b.heartbeat().Beat
	runObserver(t, o)
	waitBeats(t, b, 3)

	// Another goroutine of zoyyad, which keeps running throughout.
	var other atomic.Int64
	quit := make(chan struct{})
	otherDone := make(chan struct{})
	go func() {
		defer close(otherDone)
		for {
			select {
			case <-quit:
				return
			case <-time.After(idle):
				other.Add(1)
			}
		}
	}()
	defer func() { close(quit); <-otherDone }()

	stuck.Store(true)
	observed := make(chan struct{})
	go func() { // the sensor's goroutine
		defer close(observed)
		o.Observe(named(1, sensor.Name{Host: "allowed.example", Own: true, TTL: 60}))
	}()
	time.Sleep(4 * idle) // the loop's pass in flight ends, the next one blocks
	writes, pings, others := b.writes.Load(), b.pings.Load(), other.Load()
	time.Sleep(40 * idle)
	if w, p := b.writes.Load(), b.pings.Load(); w != writes || p != pings {
		t.Fatalf("the stuck loop still beat: writes %d -> %d, pings %d -> %d", writes, w, pings, p)
	}
	if other.Load() <= others+10 {
		t.Fatalf("the other goroutine ran %d times while the loop was stuck; the test needs it alive", other.Load()-others)
	}

	close(release)
	<-observed
	waitBeats(t, b, max(writes, pings)+3)
}

// Run beats once when it starts, before any pass, and not after it ended.
func TestTheDecisionLoopBeatsFromItsStartUntilItsEnd(t *testing.T) {
	b := &beats{}
	o := &Observer{idle: time.Hour}
	o.Beat = b.heartbeat().Beat
	stop := runObserver(t, o)
	waitBeats(t, b, 0)
	stop()
	n := b.writes.Load()
	time.Sleep(20 * time.Millisecond)
	if b.writes.Load() != n {
		t.Fatal("a beat after Run ended")
	}
}

// A heartbeat the sensor refuses to write (its queue ended in a strict
// mode) also skips the watchdog's ping, so systemd restarts zoyyad.
func TestAFailedHeartbeatSkipsThePing(t *testing.T) {
	pings := 0
	h := &Heartbeat{Write: func() error { return errors.New("queue down") }, Ping: func() error { pings++; return nil }}
	h.Beat(time.Unix(1, 0))
	if pings != 0 {
		t.Fatalf("%d pings after a failed write, want 0", pings)
	}
	h.Write = func() error { return nil }
	h.Beat(time.Unix(2, 0))
	if pings != 1 {
		t.Fatalf("%d pings after a good write, want 1", pings)
	}
}
