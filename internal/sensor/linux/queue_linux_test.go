package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/sensor"
)

// A config message the kernel refuses comes back to the reader as an
// error. It keeps the queue: the kernel kept the queue's earlier flags, so
// a strict mode stays strict, and the next tick sends the switch again.
// Only an error the queue cannot read past ends it, and so does one of
// those errnos with no switch out: then it is no refusal.
func TestAQueueReadErrorEndsTheQueueOnlyWhenItCannotGoOn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		goOn    bool
		resend  bool
		refused uint64
		lost    uint64
	}{
		{"refused, not bound", &netlink.OpError{Op: "receive", Err: unix.EPERM}, true, true, 1, 0},
		{"refused, no queue", &netlink.OpError{Op: "receive", Err: unix.ENODEV}, true, true, 1, 0},
		{"refused, bad flags", &netlink.OpError{Op: "receive", Err: unix.EINVAL}, true, true, 1, 0},
		{"refused, no such flag", &netlink.OpError{Op: "receive", Err: unix.EOPNOTSUPP}, true, true, 1, 0},
		{"socket buffer full", &netlink.OpError{Op: "receive", Err: unix.ENOBUFS}, true, false, 0, 1},
		{"socket gone", fmt.Errorf("receive: %w", unix.EBADF), false, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &queue{stats: &queueStats{}}
			q.switchSent.Store(time.Now().UnixNano()) // a switch is out
			var ended error
			ret := q.readError(tc.err, func(err error) { ended = err })
			if goOn := ret == 0; goOn != tc.goOn {
				t.Fatalf("goes on %v, want %v (ended: %v)", goOn, tc.goOn, ended)
			}
			if tc.goOn && ended != nil {
				t.Fatalf("ended the queue: %v", ended)
			}
			if !tc.goOn && !errors.Is(ended, tc.err) && ended == nil {
				t.Fatal("an error the queue cannot read past did not end it")
			}
			if got := q.resend.Load(); got != tc.resend {
				t.Errorf("resend %v, want %v", got, tc.resend)
			}
			if q.stats.switchRefused != tc.refused || q.stats.lost != tc.lost {
				t.Errorf("refused %d, lost %d; want %d, %d", q.stats.switchRefused, q.stats.lost, tc.refused, tc.lost)
			}
		})
	}
}

// The errnos of a refusal end the queue when no switch is out: they are
// then an error of the socket, not the kernel's answer to a switch.
func TestARefusalErrnoWithNoSwitchOutEndsTheQueue(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EPERM, unix.ENODEV, unix.EINVAL, unix.EOPNOTSUPP} {
		q := &queue{stats: &queueStats{}}
		var ended error
		if ret := q.readError(&netlink.OpError{Op: "receive", Err: errno}, func(err error) { ended = err }); ret != 1 || ended == nil {
			t.Errorf("%v with no switch out: goes on (%d), want the queue ended", errno, ret)
		}
		q.switchSent.Store(time.Now().Add(-time.Minute).UnixNano()) // long answered
		ended = nil
		if ret := q.readError(&netlink.OpError{Op: "receive", Err: errno}, func(err error) { ended = err }); ret != 1 || ended == nil {
			t.Errorf("%v a minute after a switch: goes on (%d), want the queue ended", errno, ret)
		}
	}
}

// A restart that fails keeps the queue down: the strict mode stays in its
// drop state, the queue's line fails, and once the restarts are spent the
// sensor gives up and says so in the journal.
func TestAFailedRestartKeepsTheQueueDown(t *testing.T) {
	var log strings.Builder
	s := New(Options{Queue: true, Log: &log})
	p := &failPolicy{f: sensor.FailState{Closed: true}}
	s.policy = p
	runs := 0
	run := func(ctx context.Context, o queueOptions) error {
		runs++
		if runs == 1 {
			o.ready()
		}
		o.down()
		return errors.New("reader broke")
	}
	s.superviseQueue(context.Background(), queueOptions{restarts: 2}, run)
	if runs != 3 {
		t.Fatalf("%d runs, want 1 and 2 restarts", runs)
	}
	if !s.queueDown.Load() {
		t.Fatal("the queue is not down after its restarts failed")
	}
	if c := downCheck(sensor.Check{Name: queueCheckName, Status: sensor.OK}, s.queueDown.Load(), p.f); c.Status != sensor.Fail {
		t.Fatalf("queue line %+v, want a failed line", c)
	}
	if !strings.Contains(log.String(), "not started again after 2 restarts") {
		t.Fatalf("journal %q lacks the give-up line", log.String())
	}
}

type failPolicy struct{ f sensor.FailState }

func (p *failPolicy) FailState() sensor.FailState { return p.f }

// A late flow counts as passed only when it passed: in a strict mode a
// late flow is dropped, and doctor's "past the deadline and passed" stays 0.
func TestALateFlowCountsAsPassedOnlyWhenItPassed(t *testing.T) {
	st := &queueStats{}
	st.decided(joinResult{}, sensor.Drop, time.Second, true)
	if st.late != 0 || st.dropped != 1 {
		t.Fatalf("late drop: late %d, dropped %d; want 0, 1", st.late, st.dropped)
	}
	st.decided(joinResult{}, sensor.Accept, time.Second, true)
	if st.late != 1 {
		t.Fatalf("late pass: late %d, want 1", st.late)
	}
}

// Enforcement is off in a strict mode whenever no queue runs: one that
// ended, and one that never started (the kernel lacks a part). The queue's
// line then fails, so status says degraded and doctor tells the person. An
// open mode keeps the line as it is.
func TestAStrictModeWithNoQueueIsAFault(t *testing.T) {
	strict, open := sensor.FailState{Closed: true}, sensor.FailState{}
	notRunning := (&queueStats{off: errQueueNotStarted}).check()
	running := (&queueStats{}).check()
	for _, tc := range []struct {
		name string
		c    sensor.Check
		down bool
		f    sensor.FailState
		want sensor.Status
	}{
		{"strict, ended", running, true, strict, sensor.Fail},
		{"strict, never started", notRunning, false, strict, sensor.Fail},
		{"strict, running", running, false, strict, sensor.OK},
		{"open, never started", notRunning, false, open, sensor.NotInstalled},
		{"open, ended", running, true, open, sensor.OK},
	} {
		if got := downCheck(tc.c, tc.down, tc.f); got.Status != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, got.Status, tc.want, got.Message)
		}
	}
}

// A queue that never started in a strict mode holds the mode in the kernel
// too: the heartbeat is the drop state, so the hooks drop new connects but
// the allow list even when the table of the start could not be written.
// The beat still succeeds, so zoyyad stays up and a person can open the
// mode again; and the queue's line fails.
func TestAQueueThatNeverStartedHoldsAStrictMode(t *testing.T) {
	s := New(Options{Queue: true, Log: io.Discard})
	p := &failPolicy{f: sensor.FailState{Closed: true}}
	s.policy = p
	s.superviseQueue(context.Background(), queueOptions{}, func(context.Context, queueOptions) error {
		return errors.New("no nfqueue")
	})
	if !s.queueAbsent.Load() {
		t.Fatal("a strict mode with a queue that never started does not hold")
	}
	st, err := beatFor(uint64(100*time.Second), p.f, s.queueDown.Load() || s.queueAbsent.Load())
	if !errors.Is(err, errQueueDown) || uint64(100*time.Second)-st.Heartbeat <= uint64(failAfter) {
		t.Fatalf("beat %+v, %v; want the drop state", st, err)
	}
	if s.queueDown.Load() {
		t.Fatal("a queue that never started fails the beat: zoyyad would restart in a loop")
	}
}

// "Enabled" comes from systemd: is-enabled's answer, and an error running
// it keeps the table (closed), since a stop that removes it opens a strict
// mode for up to 3 seconds.
func TestTheUnitIsEnabledAsSystemdSays(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, true},
		{&exec.ExitError{}, false},
		{errors.New("no systemctl"), true},
	} {
		if got := enabledFrom(func() error { return tc.err }); got != tc.want {
			t.Errorf("is-enabled %v: enabled %v, want %v", tc.err, got, tc.want)
		}
	}
}
