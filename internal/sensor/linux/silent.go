package linux

import (
	"slices"
	"sync"
	"time"
)

// silentWait is how long a UDP socket is watched after its connect. glibc
// closes the sockets it connects to sort the addresses of a name at once;
// a socket still open after this may send later, so it is never named.
const silentWait = 30 * time.Second

// silentMax bounds the sockets watched at once; a connect past it is not
// watched, so its row is never marked.
const silentMax = 8192

// sockBytesFull is how many entries of the bytes map make a read count as
// full. The map is an LRU whose free lists are per CPU, so it may drop an
// entry well before it holds sockBytesSize: past this, a socket with no
// count may be one whose count was dropped.
const sockBytesFull = sockBytesSize * 3 / 4

// silentWatch keeps the UDP connects whose sockets may close with nothing
// sent, by cookie, with the time of the first connect. The reader puts, the
// traffic loop settles.
type silentWatch struct {
	mu    sync.Mutex
	since map[uint64]time.Time
}

func newSilentWatch() *silentWatch {
	return &silentWatch{since: make(map[uint64]time.Time)}
}

// put watches the socket of a UDP connect seen at at. A socket already
// watched keeps its first time.
func (w *silentWatch) put(cookie uint64, at time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.since[cookie]; ok || len(w.since) >= silentMax {
		return
	}
	w.since[cookie] = at
}

// cookies are the sockets watched now, for the traffic loop to look up
// before it reads the counts.
func (w *silentWatch) cookies() []uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]uint64, 0, len(w.since))
	for c := range w.since {
		out = append(out, c)
	}
	return out
}

// settle takes one read of the counts and returns the sockets proven to
// have closed with nothing sent, the lowest cookie first. closed holds the
// sockets found gone before counts was read: every packet of such a socket
// was counted before the read, so a count of nothing sent is the whole
// truth, unless full says the map may have dropped counts. A socket is
// named or dropped once:
//   - one with sent bytes is dropped;
//   - one closed is named, or dropped when full;
//   - one open at silentWait after its connect is dropped;
//   - any other stays for the next read.
func (w *silentWatch) settle(closed map[uint64]bool, counts map[uint64]byteCount, full bool, now time.Time) []uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var silent []uint64
	for c, at := range w.since {
		switch {
		case counts[c].Up > 0:
		case closed[c]:
			if !full {
				silent = append(silent, c)
			}
		case now.Sub(at) >= silentWait:
		default:
			continue
		}
		delete(w.since, c)
	}
	slices.Sort(silent)
	return silent
}
