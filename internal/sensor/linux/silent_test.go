package linux

import (
	"reflect"
	"testing"
	"time"
)

// A UDP socket that closed before a read in which it has no count sent
// nothing: it is named once. One with a count of sent bytes, or one still
// open, is not.
func TestSilentWatchNamesASocketThatClosedWithNothingSent(t *testing.T) {
	w := newSilentWatch()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	for _, c := range []uint64{1, 2, 3, 4} {
		w.put(c, t0)
	}
	closed := map[uint64]bool{1: true, 2: true, 4: true}
	counts := map[uint64]byteCount{2: {Up: 43}, 4: {Down: 90}}
	got := w.settle(closed, counts, false, t0.Add(15*time.Second))
	if want := []uint64{1, 4}; !reflect.DeepEqual(got, want) {
		t.Fatalf("silent %v; want %v (2 sent, 3 is open)", got, want)
	}
	if got := w.settle(closed, nil, false, t0.Add(20*time.Second)); len(got) != 0 {
		t.Fatalf("silent %v on the next read; want each socket named once", got)
	}
	if got := w.settle(map[uint64]bool{3: true}, nil, false, t0.Add(25*time.Second)); !reflect.DeepEqual(got, []uint64{3}) {
		t.Fatalf("silent %v; want 3 once it closed", got)
	}
}

// When the counts may have lost entries, an absent count proves nothing:
// no socket is named, and the ones that closed are dropped.
func TestSilentWatchNamesNothingWhenTheCountsWereFull(t *testing.T) {
	w := newSilentWatch()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	w.put(1, t0)
	w.put(2, t0)
	if got := w.settle(map[uint64]bool{1: true}, nil, true, t0.Add(time.Second)); len(got) != 0 {
		t.Fatalf("silent %v with full counts", got)
	}
	if got := w.settle(map[uint64]bool{1: true, 2: true}, nil, false, t0.Add(2*time.Second)); !reflect.DeepEqual(got, []uint64{2}) {
		t.Fatalf("silent %v; want 2 only, 1 was dropped", got)
	}
}

// A socket still open after silentWait is dropped: it may send later.
func TestSilentWatchDropsASocketStillOpen(t *testing.T) {
	w := newSilentWatch()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	w.put(1, t0)
	if got := w.settle(nil, nil, false, t0.Add(silentWait)); len(got) != 0 {
		t.Fatalf("silent %v", got)
	}
	if got := w.settle(map[uint64]bool{1: true}, nil, false, t0.Add(silentWait+time.Second)); len(got) != 0 {
		t.Fatalf("silent %v; a socket open past the wait must not be named", got)
	}
}

// The watch holds at most silentMax sockets; a socket past it is not
// watched, so never named.
func TestSilentWatchIsBounded(t *testing.T) {
	w := newSilentWatch()
	t0 := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	for c := range uint64(silentMax + 1) {
		w.put(c+1, t0)
	}
	if got := w.settle(map[uint64]bool{silentMax + 1: true}, nil, false, t0.Add(time.Second)); len(got) != 0 {
		t.Fatalf("silent %v; the socket past the bound was watched", got)
	}
	if n := len(w.cookies()); n != silentMax {
		t.Fatalf("%d sockets watched; want %d", n, silentMax)
	}
}
