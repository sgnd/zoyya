package linux

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// A switch into a strict mode that did not take effect fails the queue's
// line with its cause, so status says degraded, until a switch goes out.
// An open mode's failed switch passes nothing it should not, so it leaves
// the line as it is.
func TestAStrictSwitchNotInForceFailsTheQueueLine(t *testing.T) {
	cause := errors.New("netlink send: i/o timeout")
	var s queueStats
	s.switched(false, cause)
	if c := s.check(); c.Status != sensor.OK {
		t.Fatalf("an open mode's failed switch: %+v", c)
	}
	s.switched(true, cause)
	c := s.check()
	if c.Status != sensor.Fail || !strings.Contains(c.Message, cause.Error()) || !strings.Contains(c.Message, "a full queue still passes") {
		t.Fatalf("a strict mode's failed switch: %+v", c)
	}
	s.switched(true, cause) // the retry fails too: still failing
	if c := s.check(); c.Status != sensor.Fail {
		t.Fatalf("after a second failure: %+v", c)
	}
	s.switched(true, nil) // the retry works
	if c := s.check(); c.Status != sensor.OK {
		t.Fatalf("after the retry went out: %+v", c)
	}
	s.switched(true, cause)
	s.switched(false, nil) // the mode went back to an open one, and that switch went out
	if c := s.check(); c.Status != sensor.OK {
		t.Fatalf("after the way back to an open mode: %+v", c)
	}
}

// A queue opened again (a restart) takes the flags of the mode in force:
// a strict switch that failed before it no longer leaves the line failing.
func TestARestartedQueueClearsAStrictSwitchNotInForce(t *testing.T) {
	var s queueStats
	s.switched(true, errors.New("netlink send: i/o timeout"))
	s.opened()
	if c := s.check(); c.Status != sensor.OK {
		t.Fatalf("after the queue opened again in the mode in force: %+v", c)
	}
}

// A failed switch back to an open mode ends a strict switch that was not
// in force, and marks nothing itself: an open mode passes a full queue by
// design.
func TestAFailedSwitchToAnOpenModeIsNotDegraded(t *testing.T) {
	cause := errors.New("netlink send: i/o timeout")
	var s queueStats
	s.switched(true, cause)
	s.switched(false, cause)
	if c := s.check(); c.Status != sensor.OK {
		t.Fatalf("after a failed switch toward an open mode: %+v", c)
	}
}
