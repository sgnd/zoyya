package linux

import (
	"slices"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bounds of the summaries of flows dropped as they came.
const (
	// floodInterval is how often the summaries go to the log: at most one
	// row per account and cause in each.
	floodInterval = 10 * time.Second
	// floodKeys bounds the accounts and causes summed at once; the flows of
	// any more are summed as one with no account.
	floodKeys = 256
)

// floodKey is one account, or none, and one cause.
type floodKey struct {
	uid   uint32
	known bool
	cause sensor.DropCause
}

// floods sums the flows the queue drops as they come (take), by the socket's
// uid and the cause, so a flood writes a few rows to the log, not one per
// packet. Its zero value is ready.
type floods struct {
	mu  sync.Mutex
	sum map[floodKey]*sensor.DropSummary
}

// add counts one flow of uid (nil: none) dropped for cause at at.
func (f *floods) add(uid *uint32, cause sensor.DropCause, at time.Time) {
	k := floodKey{cause: cause}
	if uid != nil {
		k.uid, k.known = *uid, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sum == nil {
		f.sum = make(map[floodKey]*sensor.DropSummary)
	}
	s, ok := f.sum[k]
	if !ok && len(f.sum) >= floodKeys {
		k = floodKey{cause: cause}
		s, ok = f.sum[k]
	}
	if !ok {
		s = &sensor.DropSummary{UID: k.uid, UIDKnown: k.known, Cause: cause, First: at, Last: at}
		f.sum[k] = s
	}
	s.Count++
	if at.Before(s.First) { // adds race, so times may come out of order
		s.First = at
	}
	if at.After(s.Last) {
		s.Last = at
	}
}

// take returns the summaries summed since the last take, in a fixed order
// (accounts by uid, then no account; each by cause),
// and starts again from none.
func (f *floods) take() []sensor.DropSummary {
	f.mu.Lock()
	sum := f.sum
	f.sum = nil
	f.mu.Unlock()
	out := make([]sensor.DropSummary, 0, len(sum))
	for _, s := range sum {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b sensor.DropSummary) int {
		switch {
		case a.UIDKnown != b.UIDKnown: // accounts first, then no account
			if a.UIDKnown {
				return -1
			}
			return 1
		case a.UID != b.UID:
			return int(int64(a.UID) - int64(b.UID))
		}
		return int(a.Cause) - int(b.Cause)
	})
	return out
}

// flush hands the summaries to l; nil l: they are dropped.
func (f *floods) flush(l sensor.DropLogger) {
	for _, s := range f.take() {
		if l != nil {
			l.DroppedMany(s)
		}
	}
}

// overflowCause is the cause of a drop take made at once.
func overflowCause(r pushResult) sensor.DropCause {
	if r == overShare {
		return sensor.DropOverShare
	}
	return sensor.DropQueueFull
}
