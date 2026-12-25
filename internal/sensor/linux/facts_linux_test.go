package linux

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// A receive that a signal keeps cutting short is tried again eintrTries
// times, then its EINTR is returned; one that succeeds after a signal
// returns its result.
func TestTheRouteReceiveRetriesEINTRAFewTimes(t *testing.T) {
	calls := 0
	_, _, err := recvfromAgainOnEINTR(func() (int, unix.Sockaddr, error) {
		calls++
		return 0, nil, unix.EINTR
	})
	if !errors.Is(err, unix.EINTR) || calls != 1+eintrTries {
		t.Fatalf("always EINTR: %v after %d calls, want EINTR after %d", err, calls, 1+eintrTries)
	}
	calls = 0
	n, _, err := recvfromAgainOnEINTR(func() (int, unix.Sockaddr, error) {
		calls++
		if calls < 3 {
			return 0, nil, unix.EINTR
		}
		return 7, nil, nil
	})
	if err != nil || n != 7 || calls != 3 {
		t.Fatalf("EINTR twice then 7 bytes: %d, %v after %d calls", n, err, calls)
	}
}
