package linux

import (
	"errors"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// A lost record is a connect with no log row, so any count above zero is a
// fault; a count that cannot be read is one too.
func TestLostCheck(t *testing.T) {
	tests := []struct {
		name   string
		n      uint64
		err    error
		status sensor.Status
		msg    string
	}{
		{"none", 0, nil, sensor.OK, "no connect was lost at the kernel ring since zoyyad started; the log rows line says what the log kept"},
		{"one", 1, nil, sensor.Fail, "1 connect(s) since zoyyad started are not in the log: the ring was full"},
		{"many", 12345, nil, sensor.Fail, "12345 connect(s) since zoyyad started are not in the log: the ring was full"},
		{"unreadable", 0, errors.New("bad file descriptor"), sensor.Fail,
			"the count of lost records cannot be read: bad file descriptor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := lostCheck(tt.n, tt.err)
			if c.Name != "lost records" || c.Status != tt.status || c.Message != tt.msg {
				t.Fatalf("%+v", c)
			}
			if (c.Status == sensor.Fail) != (c.Fix != "") {
				t.Fatalf("%+v: a fault has a fix, a pass has none", c)
			}
		})
	}
}

// A lost exec or fork record makes the parents it may concern not known.
func TestLostProcCheck(t *testing.T) {
	if c := lostProcCheck(0, nil); c.Name != "lost process records" || c.Status != sensor.OK || c.Fix != "" {
		t.Fatalf("%+v", c)
	}
	c := lostProcCheck(3, nil)
	if c.Status != sensor.Fail || c.Fix == "" ||
		c.Message != "3 exec or fork record(s) since zoyyad started were lost: the ring was full, and each parent held then shows as not known until its next exec" {
		t.Fatalf("%+v", c)
	}
	if c := lostProcCheck(0, errors.New("bad file descriptor")); c.Status != sensor.Fail ||
		c.Message != "the count of lost process records cannot be read: bad file descriptor" {
		t.Fatalf("%+v", c)
	}
}

// A send left off the ring is a send with no log row, but skipping is the
// guard that keeps process records safe: the count is shown, not a fault.
// A count that cannot be read is a fault.
func TestSendSkippedCheck(t *testing.T) {
	if c := sendSkippedCheck(0, nil); c.Name != "skipped send records" || c.Status != sensor.OK || c.Fix != "" ||
		c.Message != "no UDP send was left off the kernel ring since zoyyad started" {
		t.Fatalf("%+v", c)
	}
	c := sendSkippedCheck(7, nil)
	if c.Status != sensor.OK || c.Fix != "" || c.Message != "7 UDP send(s) since zoyyad started are not in the log: "+
		"the ring was over half full, and its other half is kept for connects, execs and forks" {
		t.Fatalf("%+v", c)
	}
	if c := sendSkippedCheck(0, errors.New("bad file descriptor")); c.Status != sensor.Fail ||
		c.Message != "the count of skipped send records cannot be read: bad file descriptor" {
		t.Fatalf("%+v", c)
	}
}
