package linux

import (
	"net/netip"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// sendsMax bounds the table of recent sends and connects, and
// sendsPerAccount the records of one account in it. A record that finds
// its account's share, or the table, full of records younger than the
// decision deadline is not kept. A send not kept leaves its flow's program
// unknown; a connect not kept leaves its flow's names unknown. Both only
// tighten, and one account cannot fill the table for the others.
const (
	sendsMax        = 65_536
	sendsPerAccount = 4096
)

// sendKey is one record: the socket, where it went, and whether it was a
// connect or a send.
type sendKey struct {
	Cookie  uint64
	Dst     netip.AddrPort
	Proto   uint8
	Connect bool
}

// sentEvent is the newest record of a key: the event as the reader proved
// it, with its names, and the kernel's time of the record (ns since boot).
type sentEvent struct {
	ev   sensor.Event
	time uint64
}

// sends holds the newest send with an address, and the newest connect, of
// each socket to each destination, for the decision deadline. The sensor's
// reader adds; the queue's workers read, and may wait a little for a record
// the reader has not reached yet (the hook writes the record before the
// packet leaves, but the reader may be behind).
type sends struct {
	mu      sync.Mutex
	entries map[sendKey]sentEvent
	perUID  map[uint32]int
	added   chan struct{} // closed and replaced on each add
	keep    uint64        // ns: how long an entry counts
}

func newSends(keep time.Duration) *sends {
	return &sends{entries: map[sendKey]sentEvent{}, perUID: map[uint32]int{}, added: make(chan struct{}), keep: uint64(keep)}
}

func recordKey(cookie uint64, dst netip.AddrPort, proto uint8, connect bool) sendKey {
	return sendKey{Cookie: cookie, Dst: netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), Proto: proto, Connect: connect}
}

// add records a send or a connect seen at the kernel time t.
func (s *sends) add(ev sensor.Event, t uint64) {
	k := recordKey(ev.Cookie, netip.AddrPortFrom(ev.IP, ev.Port), ev.Protocol, !ev.Send)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.entries[k]; ok {
		s.perUID[old.ev.UID]--
		delete(s.entries, k)
	}
	if len(s.entries) >= sendsMax || s.perUID[ev.UID] >= sendsPerAccount {
		s.sweep(t)
		if len(s.entries) >= sendsMax || s.perUID[ev.UID] >= sendsPerAccount {
			return
		}
	}
	s.entries[k] = sentEvent{ev: ev, time: t}
	s.perUID[ev.UID]++
	close(s.added)
	s.added = make(chan struct{})
}

// sweep removes the records older than the deadline at t.
func (s *sends) sweep(t uint64) {
	for key, e := range s.entries {
		if e.time+s.keep < t {
			delete(s.entries, key)
			if s.perUID[e.ev.UID]--; s.perUID[e.ev.UID] <= 0 {
				delete(s.perUID, e.ev.UID)
			}
		}
	}
}

// since returns the newest send on cookie to dst made at or after t, and
// waits up to wait for one to come.
func (s *sends) since(cookie uint64, dst netip.AddrPort, proto uint8, t uint64, wait time.Duration) (sensor.Event, bool) {
	return s.wait(recordKey(cookie, dst, proto, false), t, wait, nil)
}

// connectSince returns the newest connect of cookie to dst by proc made at
// or after t, and waits up to wait for one to come.
func (s *sends) connectSince(cookie uint64, dst netip.AddrPort, proto uint8, proc sensor.ProcessKey, t uint64, wait time.Duration) (sensor.Event, bool) {
	return s.wait(recordKey(cookie, dst, proto, true), t, wait, &proc)
}

func (s *sends) wait(k sendKey, t uint64, wait time.Duration, proc *sensor.ProcessKey) (sensor.Event, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		s.mu.Lock()
		e, ok := s.entries[k]
		added := s.added
		s.mu.Unlock()
		if ok && e.time >= t && (proc == nil || e.ev.Process == *proc) {
			return e.ev, true
		}
		select {
		case <-added:
		case <-timer.C:
			return sensor.Event{}, false
		}
	}
}
