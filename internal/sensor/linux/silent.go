package linux

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The maps of bpf/sensor.c behind the watch. sock_dropped counts, per CPU,
// the TCP and UDP sockets whose sock map entry the LRU dropped, at their
// release; udp_released holds the cookie of each UDP socket released.
const (
	sockDroppedName = "sock_dropped"
	udpReleasedName = "udp_released"
	udpReleasedSize = 16384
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
// the count of sock map drops at the read before it.
type watched struct {
	at    time.Time
	drops uint64
}

// silentWatch keeps the UDP connects whose sockets may close with nothing
// sent, by cookie. The reader puts, the traffic loop settles.
type silentWatch struct {
	mu    sync.Mutex
	since map[uint64]watched
	drops uint64 // the count of sock map drops at the last read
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
	w.since[cookie] = watched{at: at, drops: w.drops}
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
// have closed with nothing sent, the lowest cookie first. drops is the
// count of sock map drops read after closed. closed holds the sockets
// found released before counts was read: every packet of such a socket
// was counted before the read, so a count of nothing sent is the whole
// truth, unless full says the map may have dropped counts. A socket is
// named or dropped once:
//   - one watched while a sock map drop was counted is dropped;
//   - one with sent bytes is dropped;
//   - one closed is named, or dropped when full;
//   - one open at silentWait after its connect is dropped;
//   - any other stays for the next read.
func (w *silentWatch) settle(drops uint64, closed map[uint64]bool, counts map[uint64]byteCount, full bool, now time.Time) []uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var silent []uint64
	for c, e := range w.since {
		switch {
		case drops != e.drops:
		case counts[c].Up > 0:
		case closed[c]:
			if !full {
				silent = append(silent, c)
			}
		case now.Sub(e.at) >= silentWait:
		default:
			continue
		}
		delete(w.since, c)
	}
	w.drops = drops
	slices.Sort(silent)
	return silent
}

// sockDroppedCheck is the doctor line of the sock map drops since the
// programs were attached. A drop is not a fault, but no UDP connect
// watched across one is marked as an address check.
func sockDroppedCheck(n uint64, err error) sensor.Check {
	const name = "dropped sockets"
	if err != nil {
		return lostLine(name, n, err, "", "")
	}
	if n == 0 {
		return sensor.Check{Name: name, Status: sensor.OK, Message: "the socket table dropped no socket since zoyyad started"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: fmt.Sprintf(
		"the socket table dropped %d socket(s) since zoyyad started, or they were made before it: "+
			"no UDP connect watched across a drop is marked as an address check", n)}
}
