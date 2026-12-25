package linux

import (
	"errors"
	"fmt"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A config message the kernel refuses comes back to the reader as an
// error. It keeps the queue: the kernel kept the queue's earlier flags, so
// a strict mode stays strict, and the next tick sends the switch again.
// Only an error the queue cannot read past ends it.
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
