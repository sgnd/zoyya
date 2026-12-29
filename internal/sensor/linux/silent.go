package linux

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// udp_released of bpf/sensor.c: the cookie of each UDP socket released,
// with whether its own sock map entry was still there.
const (
	udpReleasedName = "udp_released"
	udpReleasedSize = 16384
	udpKept         = 1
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

// watched is one socket of the watch: the time of its first connect, and
// the number of the read that saw it released, 0 before.
type watched struct {
	at       time.Time
	closedAt uint64
}

// silentWatch keeps the UDP connects whose sockets may close with nothing
// sent, by cookie. The reader puts, the traffic loop settles.
type silentWatch struct {
	mu    sync.Mutex
	since map[uint64]watched
	reads uint64 // the reads settled so far
	drops uint64 // the watched sockets whose own entry was gone at release
}

func newSilentWatch() *silentWatch {
	return &silentWatch{since: make(map[uint64]watched)}
}

// put watches the socket of a UDP connect seen at at. A socket already
// watched keeps its first time.
func (w *silentWatch) put(cookie uint64, at time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.since[cookie]; ok || len(w.since) >= silentMax {
		return
	}
	w.since[cookie] = watched{at: at}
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

// dropped is the count of watched sockets whose own sock map entry was
// gone at their release.
func (w *silentWatch) dropped() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.drops
}

// settle takes one read of the counts and returns the sockets proven to
// have closed with nothing sent, the lowest cookie first. released holds
// the sockets whose release was seen before counts was read, each with
// whether its own sock map entry was there until then. A socket is named
// at the second read after the one that saw it released, so a datagram
// still on its way at the release has a full read interval to be
// counted. A socket is named or dropped once:
//   - one released without its own entry is dropped, and counted;
//   - one with sent bytes at any read is dropped;
//   - one released is dropped when the counts were full at any read since,
//     and named at the second read after;
//   - one open at silentWait after its connect is dropped;
//   - any other stays for the next read.
func (w *silentWatch) settle(released map[uint64]bool, counts map[uint64]byteCount, full bool, now time.Time) []uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reads++
	var silent []uint64
	for c, e := range w.since {
		if kept, ok := released[c]; ok && e.closedAt == 0 {
			if !kept {
				w.drops++
				delete(w.since, c)
				continue
			}
			e.closedAt = w.reads
			w.since[c] = e
		}
		switch {
		case counts[c].Up > 0:
		case e.closedAt != 0:
			if full {
				break
			}
			if w.reads < e.closedAt+2 {
				continue
			}
			silent = append(silent, c)
		case now.Sub(e.at) >= silentWait:
		default:
			continue
		}
		delete(w.since, c)
	}
	slices.Sort(silent)
	return silent
}

// sockDroppedCheck is the doctor line of the watched UDP sockets whose own
// sock map entry was gone at their release. It is not a fault: such a
// socket is only never marked as an address check.
func sockDroppedCheck(n uint64) sensor.Check {
	const name = "dropped sockets"
	if n == 0 {
		return sensor.Check{Name: name, Status: sensor.OK, Message: "the socket table dropped no watched UDP socket since zoyyad started"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: fmt.Sprintf(
		"the socket table dropped %d UDP socket(s) since zoyyad started before they closed: "+
			"none of them is marked as an address check", n)}
}
