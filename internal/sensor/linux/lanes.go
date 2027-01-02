package linux

import (
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The queue's backlog is split into one lane per account, and the workers
// take the lanes in turn. The account is the person the socket's uid
// counts as (laneOf): a uid in a range of /etc/subuid counts as the login
// that owns the range, so one person's uids share one lane, however many
// there are.
// One account then holds at most laneShare packets, and one account's
// flood delays another account's packet by about one join per busy
// account, not by the whole flood.
const (
	// laneShare is the most packets of one account that wait at once. A
	// packet past it is dropped: only the account that floods pays.
	laneShare = 64
	// laneLate is how many packets of its own account a late packet had
	// ahead of it for its lateness to count as its own account's flood:
	// such a packet is dropped, any other late packet passes.
	laneLate = 8
	// queueBacklog bounds the packets taken and not yet joined, of every
	// account together; one more passes at once.
	queueBacklog = 1024
	// noUID is the lane of a packet with no socket uid (a kernel socket).
	// It is above every account.ID, which holds a uid, or bit 32 and a
	// range's start.
	noUID = uint64(1) << 33
)

// job is one packet taken from the queue.
type job struct {
	id      uint32
	payload []byte
	taken   uint64 // ns since boot
	at      time.Time
	acct    uint64 // the account of the socket's uid (laneOf), or noUID
	ahead   int    // packets of the same account waiting when it came
}

// pushResult is what lanes.push did with a job.
type pushResult uint8

const (
	pushed      pushResult = iota
	overShare              // the account holds its share: drop the packet
	fullLanes              // every lane together holds queueBacklog: pass the packet
	closedLanes            // the queue stops: pass the packet
)

func (r pushResult) String() string {
	return [...]string{"pushed", "over share", "full", "closed"}[r]
}

// overflowVerdict is the verdict on a packet push did not take: past its
// account's share it is dropped in every mode, so only the account that
// floods pays; with the backlog full it is a flow nothing decided
// (undecided). While the queue stops it gets the fail action of f alone, as
// every flow does once zoyyad is gone.
func overflowVerdict(r pushResult, f sensor.FailState) sensor.Verdict {
	switch r {
	case overShare:
		return sensor.Drop
	case closedLanes:
		f.DropUndecided = false
	}
	return undecided(f)
}

// laneOf is the lane of a packet whose socket has uid: the account of
// accounts that uid counts as; with no table (a test), the uid itself.
func laneOf(accounts *account.Table, uid uint32, now time.Time) uint64 {
	if accounts == nil {
		return uint64(uid)
	}
	return uint64(accounts.Of(uid, now))
}

// lateDrops tells whether a packet past the deadline is dropped: when its
// own account had laneLate or more packets ahead of it.
func lateDrops(j job) bool { return j.ahead >= laneLate }

// lanes holds the packets taken and not yet decided.
type lanes struct {
	mu     sync.Mutex
	ready  *sync.Cond
	q      map[uint64][]job
	order  []uint64 // accounts with a waiting packet, in turn
	total  int
	closed bool
}

func newLanes() *lanes {
	l := &lanes{q: map[uint64][]job{}}
	l.ready = sync.NewCond(&l.mu)
	return l
}

// push adds j to its account's lane. It never blocks.
func (l *lanes) push(j job) pushResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	lane := l.q[j.acct]
	switch {
	case l.closed:
		return closedLanes
	case len(lane) >= laneShare:
		return overShare
	case l.total >= queueBacklog:
		return fullLanes
	}
	j.ahead = len(lane)
	if len(lane) == 0 {
		l.order = append(l.order, j.acct)
	}
	l.q[j.acct] = append(lane, j)
	l.total++
	l.ready.Signal()
	return pushed
}

// pop waits for a packet and returns the first of the next account in
// turn; false once the lanes are closed and empty.
func (l *lanes) pop() (job, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.total == 0 {
		if l.closed {
			return job{}, false
		}
		l.ready.Wait()
	}
	acct := l.order[0]
	l.order = l.order[1:]
	lane := l.q[acct]
	j := lane[0]
	if len(lane) == 1 {
		delete(l.q, acct)
	} else {
		l.q[acct] = lane[1:]
		l.order = append(l.order, acct)
	}
	l.total--
	return j, true
}

// close takes no more packets and wakes the workers; they hand out what
// is held, then end. It may be called more than once.
func (l *lanes) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.ready.Broadcast()
}
