package linux

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

var w0 = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

// read is the time of the traffic read n after w0.
func read(n int) time.Time { return w0.Add(time.Duration(n) * sensor.TrafficEvery) }

// A UDP socket released with its own entry kept, and with no sent bytes at
// that read and the next, is named at the second read after the one that
// saw it released, once. One with sent bytes, or one still open, is not.
func TestSilentWatchNamesASocketThatClosedWithNothingSent(t *testing.T) {
	w := newSilentWatch()
	for _, c := range []uint64{1, 2, 3, 4} {
		w.put(c, w0)
	}
	released := map[uint64]bool{1: true, 2: true, 4: true}
	counts := map[uint64]byteCount{2: {Up: 43}, 4: {Down: 90}}
	if got := w.settle(released, counts, false, read(1)); len(got) != 0 {
		t.Fatalf("silent %v at the read that saw the release", got)
	}
	if got := w.settle(nil, nil, false, read(2)); len(got) != 0 {
		t.Fatalf("silent %v at the first read after it", got)
	}
	if got := w.settle(nil, nil, false, read(3)); !reflect.DeepEqual(got, []uint64{1, 4}) {
		t.Fatalf("silent %v; want 1 and 4 (2 sent, 3 is open)", got)
	}
	if got := w.settle(nil, nil, false, read(4)); len(got) != 0 {
		t.Fatalf("silent %v; want each socket named once", got)
	}
}

// A socket closed at read N with no count is not named at read N, and is
// dropped when a count of sent bytes shows up at read N+1.
func TestSilentWatchDropsASocketWhoseCountCameLate(t *testing.T) {
	w := newSilentWatch()
	w.put(1, w0)
	if got := w.settle(map[uint64]bool{1: true}, nil, false, read(1)); len(got) != 0 {
		t.Fatalf("silent %v at read N", got)
	}
	w.settle(nil, map[uint64]byteCount{1: {Up: 60}}, false, read(2))
	if got := w.settle(nil, nil, false, read(3)); len(got) != 0 {
		t.Fatalf("silent %v; the socket sent, counted one read late", got)
	}
}

// When the counts may have lost entries at any read between the release
// and the name, an absent count proves nothing: the socket is dropped.
func TestSilentWatchNamesNothingWhenTheCountsWereFull(t *testing.T) {
	w := newSilentWatch()
	w.put(1, w0)
	w.put(2, w0)
	w.settle(map[uint64]bool{1: true, 2: true}, nil, false, read(1))
	w.settle(nil, nil, true, read(2))
	if got := w.settle(nil, nil, false, read(3)); len(got) != 0 {
		t.Fatalf("silent %v after full counts", got)
	}
}

// A socket whose own entry was gone at its release is never named, and is
// counted as a drop; another socket is named as before.
func TestSilentWatchProvesEachSocketOnItsOwn(t *testing.T) {
	w := newSilentWatch()
	w.put(1, w0)
	w.put(2, w0)
	w.settle(map[uint64]bool{1: false, 2: true}, nil, false, read(1))
	w.settle(nil, nil, false, read(2))
	if got := w.settle(nil, nil, false, read(3)); !reflect.DeepEqual(got, []uint64{2}) {
		t.Fatalf("silent %v; want 2 only", got)
	}
	if n := w.dropped(); n != 1 {
		t.Fatalf("%d drops; want 1", n)
	}
}

// A socket still open after silentWait is dropped: it may send later.
func TestSilentWatchDropsASocketStillOpen(t *testing.T) {
	w := newSilentWatch()
	w.put(1, w0)
	if got := w.settle(nil, nil, false, w0.Add(silentWait)); len(got) != 0 {
		t.Fatalf("silent %v", got)
	}
	w.settle(map[uint64]bool{1: true}, nil, false, w0.Add(silentWait+time.Second))
	w.settle(nil, nil, false, w0.Add(silentWait+2*time.Second))
	if got := w.settle(nil, nil, false, w0.Add(silentWait+3*time.Second)); len(got) != 0 {
		t.Fatalf("silent %v; a socket open past the wait must not be named", got)
	}
}

// The watch holds at most silentMax sockets; a socket past it is not
// watched, so never named.
func TestSilentWatchIsBounded(t *testing.T) {
	w := newSilentWatch()
	for c := range uint64(silentMax + 1) {
		w.put(c+1, w0)
	}
	if n := len(w.cookies()); n != silentMax {
		t.Fatalf("%d sockets watched; want %d", n, silentMax)
	}
	w.settle(map[uint64]bool{silentMax + 1: true}, nil, false, read(1))
	w.settle(nil, nil, false, read(2))
	if got := w.settle(nil, nil, false, read(3)); len(got) != 0 {
		t.Fatalf("silent %v; the socket past the bound was watched", got)
	}
}

func TestSockDroppedCheck(t *testing.T) {
	if c := sockDroppedCheck(0); c.Status != sensor.OK || c.Name != "dropped sockets" {
		t.Fatalf("none: %+v", c)
	}
	if c := sockDroppedCheck(3); c.Status != sensor.OK || !strings.Contains(c.Message, "3 UDP socket(s)") {
		t.Fatalf("three: %+v", c)
	}
}
