package linux

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// The fail state follows the mode: the strict modes close, and their
// fail allow list is exactly the switches that are on. A mode that fails
// open writes no allow list: it lets everything pass anyway.
func TestTheFailStateFollowsTheMode(t *testing.T) {
	for _, tt := range []struct {
		name string
		f    sensor.FailState
		want failState
	}{
		{"open", sensor.FailState{}, failState{Heartbeat: 7, Action: failOpen}},
		{"open ignores the switches", sensor.FailState{AllowDNS: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failOpen}},
		{"closed with nothing", sensor.FailState{Closed: true}, failState{Heartbeat: 7, Action: failClosed}},
		{"closed with localhost", sensor.FailState{Closed: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowLocalhost}},
		{"closed with dns", sensor.FailState{Closed: true, AllowDNS: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowDNS}},
		{"closed with both", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowDNS | allowLocalhost}},
	} {
		if got := beatState(7, tt.f); got != tt.want {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
	// The values the programs read (bpf/sensor.c).
	if failOpen != 0 || failClosed != 1 || allowLocalhost != 1 || allowDNS != 2 {
		t.Fatal("the fail values differ from bpf/sensor.c")
	}
}

// A queued flow nothing decided (no decider, past the deadline, an
// unreadable packet, a panic, a full backlog) gets the fail action of the
// mode: dropped in a mode that fails closed, else accepted.
func TestAnUndecidedFlowGetsTheFailAction(t *testing.T) {
	if undecided(sensor.FailState{Closed: true}) != sensor.Drop || undecided(sensor.FailState{}) != sensor.Accept {
		t.Fatal("undecided does not follow the fail action")
	}
}

// While block-all waits for its confirmation a running zoyyad drops a flow
// it could not decide, and what the kernel does without zoyyad stays that of
// the mode that comes back: the fail map, the table and the full queue open.
func TestAModeThatWaitsDropsOnlyWhileZoyyadRuns(t *testing.T) {
	waits := sensor.FailState{DropUndecided: true}
	if undecided(waits) != sensor.Drop {
		t.Error("an undecided flow passes while block-all waits")
	}
	if got, want := beatState(7, waits), beatState(7, sensor.FailState{}); got != want {
		t.Errorf("fail map %+v, want the open %+v", got, want)
	}
	if got, want := tableFor(waits, nil).key(), tableFor(sensor.FailState{}, nil).key(); got != want {
		t.Errorf("table %s, want the open %s", got, want)
	}
	if !passesWhenFull(waits) || keepTable(waits, true, func() bool { return true }) {
		t.Error("the kernel's part does not stay open")
	}
}

// The kernel's queue, full or past its socket's buffer, passes a packet
// only in a mode that fails open: a strict mode drops it.
func TestAFullKernelQueuePassesOnlyInAnOpenMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    sensor.FailState
		open bool
	}{
		{"silent-allow", sensor.FailState{}, true},
		{"silent-deny", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, false},
		{"block-all", sensor.FailState{Closed: true}, false},
	} {
		if got := passesWhenFull(tc.f); got != tc.open {
			t.Errorf("%s: passesWhenFull %v, want %v", tc.name, got, tc.open)
		}
	}
}

// A mode change reaches the kernel's queue: followFullAction sets the
// action of a full queue once the fail state turns closed, and again once
// it turns open, and sends nothing while it stays the same.
func TestTheFullActionFollowsAModeChange(t *testing.T) {
	var mu sync.Mutex
	cur := sensor.FailState{}
	var sent []bool // passesWhenFull of each switch sent
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followMode(ctx, time.Millisecond, modeKey(sensor.FailState{}),
			withKey(func() sensor.FailState { mu.Lock(); defer mu.Unlock(); return cur }),
			func(f sensor.FailState) error {
				mu.Lock()
				defer mu.Unlock()
				sent = append(sent, passesWhenFull(f))
				return nil
			},
			func(err error) { t.Errorf("failed: %v", err) }, func() bool { return false }, nil)
	}()
	waitSent := func(n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			mu.Lock()
			got := len(sent)
			mu.Unlock()
			if got >= n {
				return
			}
		}
		t.Fatalf("fewer than %d switches sent", n)
	}
	time.Sleep(20 * time.Millisecond) // unchanged: nothing sent
	mu.Lock()
	if len(sent) != 0 {
		t.Errorf("sent %v with no mode change", sent)
	}
	cur = sensor.FailState{Closed: true}
	mu.Unlock()
	waitSent(1)
	mu.Lock()
	cur = sensor.FailState{}
	mu.Unlock()
	waitSent(2)
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || sent[0] || !sent[1] {
		t.Fatalf("switches sent %v, want [false true] (closed, then open)", sent)
	}
}

// A switch the kernel refused is sent again on the next tick, also when
// the mode did not change since: again tells the loop so.
func TestARefusedSwitchIsSentAgain(t *testing.T) {
	var mu sync.Mutex
	sent := 0
	refused := true // the first switch comes back refused
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followMode(ctx, time.Millisecond, modeKey(sensor.FailState{}),
			withKey(func() sensor.FailState { return sensor.FailState{Closed: true} }),
			func(sensor.FailState) error { mu.Lock(); sent++; mu.Unlock(); return nil },
			func(error) {},
			func() bool {
				mu.Lock()
				defer mu.Unlock()
				r := refused && sent == 1
				if r {
					refused = false
				}
				return r
			}, nil)
	}()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		n := sent
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d switches sent, want the refused one again", n)
		}
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if sent != 2 {
		t.Fatalf("%d switches sent, want 2", sent)
	}
}

// A switch the socket cannot send keeps the queue and tries again on the
// next tick: ending the queue would remove its table while zoyyad still
// beats, and every flow would pass. Each failure goes to failed.
func TestAFailedSwitchIsTriedAgain(t *testing.T) {
	var mu sync.Mutex
	tries, fails := 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followMode(ctx, time.Millisecond, modeKey(sensor.FailState{}),
			withKey(func() sensor.FailState { return sensor.FailState{Closed: true} }),
			func(sensor.FailState) error {
				mu.Lock()
				defer mu.Unlock()
				tries++
				if tries < 3 {
					return errors.New("no buffer")
				}
				return nil
			},
			func(error) { mu.Lock(); fails++; mu.Unlock() }, func() bool { return false }, nil)
	}()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		n := tries
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d tries, want 3", n)
		}
	}
	time.Sleep(20 * time.Millisecond) // applied now: no more tries
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if tries != 3 || fails != 2 {
		t.Fatalf("%d tries and %d failures, want 3 and 2", tries, fails)
	}
}

// While the queue is down in a strict mode, the heartbeat is the drop
// state: written already older than failAfter, so the programs apply the
// fail action at once, and the beat reports an error, so the watchdog is
// not pinged. An open mode, or a queue that runs, beats as before.
func TestADownQueueInAStrictModeBeatsTheDropState(t *testing.T) {
	now := uint64(100 * time.Second)
	strict := sensor.FailState{Closed: true, AllowDNS: true}
	st, err := beatFor(now, strict, true)
	if err == nil || st.Action != failClosed || st.Allow != allowDNS || now-st.Heartbeat <= uint64(failAfter) {
		t.Fatalf("down, strict: %+v, %v; want closed, allow list kept, a heartbeat older than %v, an error", st, err, failAfter)
	}
	if st, err := beatFor(now, strict, false); err != nil || st.Heartbeat != now {
		t.Fatalf("running, strict: %+v, %v", st, err)
	}
	if st, err := beatFor(now, sensor.FailState{}, true); err != nil || st.Heartbeat != now || st.Action != failOpen {
		t.Fatalf("down, open: %+v, %v", st, err)
	}
	if st, _ := beatFor(uint64(time.Second), strict, true); st.Heartbeat != 0 {
		t.Fatalf("down early after boot: heartbeat %d, want 0 (never)", st.Heartbeat)
	}
}

// doctor names each place where the fail state on Linux is weaker than the
// mode table promises, so no person takes a strict mode for a closed boot.
func TestFailGapsNameEveryGap(t *testing.T) {
	got := failGapChecks(service.WatchdogTimeout)
	want := map[string]string{
		"fail state: boot":         "open until zoyyad runs",
		"fail state: failed start": "stays open",
		"fail state: crash":        "dropped",
		"fail state: hang":         "watchdog",
		"fail state: containers":   "network namespace",
		"fail state: strict modes": "fail closed",
		"fail state: way out":      "sudo rm -r",
		"fail state: queue full":   "dropped in silent-deny and block-all",
	}
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		w, ok := want[c.Name]
		if !ok {
			t.Errorf("unexpected line %q", c.Name)
			continue
		}
		if c.Status != sensor.OK {
			t.Errorf("%s: status %d, want OK (a known limit, not a fault)", c.Name, c.Status)
		}
		if !strings.Contains(c.Message, w) {
			t.Errorf("%s: %q lacks %q", c.Name, c.Message, w)
		}
	}
}

// The hang line names the watchdog the unit sets, not a number of its own.
func TestTheHangLineNamesTheUnitsWatchdog(t *testing.T) {
	for _, c := range failGapChecks(7 * time.Second) {
		if c.Name == "fail state: hang" && !strings.Contains(c.Message, "(7s)") {
			t.Fatalf("hang: %q, want the watchdog 7s", c.Message)
		}
	}
	want := "(" + service.WatchdogTimeout.String() + ")"
	for _, c := range failGapChecks(service.WatchdogTimeout) {
		if c.Name == "fail state: hang" && !strings.Contains(c.Message, want) {
			t.Fatalf("hang: %q, want %s", c.Message, want)
		}
	}
	if !strings.Contains(service.Unit("/x"), "WatchdogSec="+"10s\n") {
		t.Fatal("the unit's WatchdogSec is not WatchdogTimeout")
	}
}

// modeKey stands in for the table key of f (tableState.key, Linux only);
// withKey gives current its key, for followMode.
func modeKey(f sensor.FailState) string { return fmt.Sprint(f) }

func withKey(current func() sensor.FailState) func() (sensor.FailState, string) {
	return func() (sensor.FailState, string) { f := current(); return f, modeKey(f) }
}

// followLoop runs followMode with a tick that never comes on its own, on
// the mode cur gives; it returns the switches sent, the request channel and
// a stop.
type followLoop struct {
	mu   sync.Mutex
	cur  sensor.FailState
	sent []bool // passesWhenFull of each switch sent
	now  chan closeRequest
	stop func()
}

func startFollow(t *testing.T, every time.Duration) *followLoop {
	t.Helper()
	l := &followLoop{now: make(chan closeRequest)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		followMode(ctx, every, modeKey(sensor.FailState{}),
			withKey(func() sensor.FailState { l.mu.Lock(); defer l.mu.Unlock(); return l.cur }),
			func(f sensor.FailState) error {
				l.mu.Lock()
				defer l.mu.Unlock()
				l.sent = append(l.sent, passesWhenFull(f))
				return nil
			},
			func(err error) { t.Errorf("failed: %v", err) }, func() bool { return false }, l.now)
	}()
	l.stop = func() { cancel(); <-done }
	t.Cleanup(l.stop)
	return l
}

func (l *followLoop) switches() []bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]bool(nil), l.sent...)
}

func (l *followLoop) ask(f sensor.FailState) closeRequest {
	r := closeRequest{f: f, key: modeKey(f), done: make(chan error, 1), release: make(chan struct{})}
	l.now <- r
	if err := <-r.done; err != nil {
		panic(err)
	}
	return r
}

func waitSwitches(t *testing.T, l *followLoop, want []bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if got := l.switches(); fmt.Sprint(got) == fmt.Sprint(want) {
			return
		}
	}
	t.Fatalf("switches %v, want %v", l.switches(), want)
}

// A close request is sent at once, not on the next tick: a strict mode put
// in force after it finds the full queue already dropping.
func TestACloseRequestIsSentBeforeTheNextTick(t *testing.T) {
	l := startFollow(t, time.Hour)
	l.ask(sensor.FailState{Closed: true})
	if got := l.switches(); len(got) != 1 || got[0] {
		t.Fatalf("switches %v when the request was answered, want [false] (closed)", got)
	}
}

// While the mode is not in force yet the loop does not follow the mode
// before it: a tick in that time would open the queue again.
func TestAHeldCloseIsNotOpenedByATick(t *testing.T) {
	l := startFollow(t, time.Millisecond)
	r := l.ask(sensor.FailState{Closed: true})
	time.Sleep(30 * time.Millisecond) // many ticks, the mode read still open
	if got := l.switches(); len(got) != 1 {
		t.Fatalf("switches %v while the close was held, want only the close", got)
	}
	l.mu.Lock()
	l.cur = sensor.FailState{Closed: true} // the strict mode is in force
	l.mu.Unlock()
	close(r.release)
	time.Sleep(30 * time.Millisecond)
	if got := l.switches(); len(got) != 1 {
		t.Fatalf("switches %v after the release, want nothing more: the queue is at the mode", got)
	}
}

// Way back: the mode that asked for the close never came (its write failed,
// or the open mode came back). After the release the queue opens again.
func TestACloseWhoseModeDidNotComeOpensAgain(t *testing.T) {
	l := startFollow(t, time.Millisecond)
	r := l.ask(sensor.FailState{Closed: true})
	close(r.release) // the mode read is still the open one
	waitSwitches(t, l, []bool{false, true})
}

// Way back: a release that never comes holds the queue for closeHold at
// most; then it follows the mode again, here the open one.
func TestACloseNeverReleasedFollowsTheModeAfterTheHold(t *testing.T) {
	l := startFollow(t, time.Millisecond)
	start := time.Now()
	l.ask(sensor.FailState{Closed: true})
	waitSwitches(t, l, []bool{false, true})
	if d := time.Since(start); d < closeHold {
		t.Fatalf("opened again after %v, before closeHold (%v)", d, closeHold)
	}
}

// Way back: after a strict mode, a change to an open mode is followed on
// the tick as before; the close path does not hold it.
func TestAChangeBackToAnOpenModeIsFollowed(t *testing.T) {
	l := startFollow(t, time.Millisecond)
	l.mu.Lock()
	l.cur = sensor.FailState{Closed: true}
	l.mu.Unlock()
	r := l.ask(sensor.FailState{Closed: true})
	close(r.release)
	l.mu.Lock()
	l.cur = sensor.FailState{}
	l.mu.Unlock()
	waitSwitches(t, l, []bool{false, true})
}

// A stop while a close is held ends the loop at once.
func TestAStopEndsAHeldClose(t *testing.T) {
	l := startFollow(t, time.Hour)
	l.ask(sensor.FailState{Closed: true})
	done := make(chan struct{})
	go func() { l.stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(closeHold / 2):
		t.Fatal("the loop did not end on the stop while a close was held")
	}
}
