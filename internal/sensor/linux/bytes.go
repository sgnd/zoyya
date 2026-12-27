package linux

import (
	"cmp"
	"slices"
	"sync"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bytes map of bpf/sensor.c: for each socket of the cgroup tree, what
// it sent and received, which the DNS programs add on each packet. An LRU:
// when it is full, the socket used least recently loses its entry and the
// bytes not read from it yet.
const (
	sockBytesName = "sock_bytes"
	sockBytesSize = 65_536
)

// byteCount mirrors struct byte_count.
type byteCount struct {
	Up, Down uint64
	UID      uint32 // the socket's owner at its first packet
	Pad      uint32
}

// sockDelta is what one socket sent and received between two reads.
type sockDelta struct {
	cookie   uint64
	uid      uint32
	up, down uint64
}

// byteDeltas keeps the counts of the last read, per socket. The sensor's
// traffic loop owns it.
type byteDeltas struct {
	last map[uint64]byteCount
}

// step takes the counts read now and returns, by cookie, what each socket
// sent and received since the last read, and the sockets whose counts did
// not grow: closed or idle, so their entries may go. A socket seen for the
// first time, or whose count went down (its entry was removed and made
// again), counts from zero. A socket not read now is forgotten.
func (d *byteDeltas) step(now map[uint64]byteCount) (deltas []sockDelta, idle []uint64) {
	next := make(map[uint64]byteCount, len(now))
	for c, cur := range now {
		next[c] = cur
		prev, seen := d.last[c]
		if seen && cur.Up == prev.Up && cur.Down == prev.Down {
			idle = append(idle, c)
			continue
		}
		up, down := cur.Up, cur.Down
		if seen && cur.Up >= prev.Up && cur.Down >= prev.Down {
			up, down = up-prev.Up, down-prev.Down
		}
		deltas = append(deltas, sockDelta{cookie: c, uid: cur.UID, up: up, down: down})
	}
	d.last = next
	slices.SortFunc(deltas, func(a, b sockDelta) int { return cmp.Compare(a.cookie, b.cookie) })
	slices.Sort(idle)
	return deltas, idle
}

// forget drops the socket with cookie once its entry is gone from the map,
// so an entry made again for it counts from zero.
func (d *byteDeltas) forget(cookie uint64) { delete(d.last, cookie) }

// owner is whom a socket's bytes count for: the program, the name and the
// account of the process of its last connect or send.
type owner struct {
	program sensor.Program
	comm    string
	uid     uint32
}

// sockOwners remembers the owner of the last connect or send the reader saw
// on each socket, for at most max sockets: past that the socket put first
// is forgotten first. The reader puts, the traffic loop gets.
type sockOwners struct {
	mu    sync.Mutex
	max   int
	of    map[uint64]owner
	order []uint64 // the cookies in the order they were first put, a ring once full
	next  int      // the place in order to reuse next, once full
}

func newSockOwners(max int) *sockOwners {
	return &sockOwners{max: max, of: make(map[uint64]owner)}
}

func (o *sockOwners) put(cookie uint64, w owner) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.of[cookie]; !ok {
		if len(o.order) < o.max {
			o.order = append(o.order, cookie)
		} else {
			delete(o.of, o.order[o.next])
			o.order[o.next] = cookie
			o.next = (o.next + 1) % o.max
		}
	}
	o.of[cookie] = w
}

func (o *sockOwners) get(cookie uint64) (owner, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w, ok := o.of[cookie]
	return w, ok
}

// traffic is the counts of deltas read at the time of t, each with its
// owner: the one owners holds, else the one find gives (the kernel's last
// connect of the socket), else an unknown program of the socket's owner.
func traffic(deltas []sockDelta, own *sockOwners, find func(cookie uint64) (owner, bool), t sensor.Traffic) []sensor.Traffic {
	out := make([]sensor.Traffic, 0, len(deltas))
	for _, d := range deltas {
		r := t
		r.Program, r.Comm, r.UID, r.Up, r.Down = sensor.Program{Why: sensor.WhyGone}, "", d.uid, d.up, d.down
		w, ok := own.get(d.cookie)
		if !ok && find != nil {
			w, ok = find(d.cookie)
		}
		if ok {
			r.Program, r.Comm, r.UID = w.program, w.comm, w.uid
		}
		out = append(out, r)
	}
	return out
}
