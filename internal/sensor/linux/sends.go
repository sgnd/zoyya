package linux

import (
	"net/netip"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// sendsMax bounds the table of recent sends. A send that finds it full of
// sends younger than the decision deadline is not kept: its flow then joins
// to no send and its program is unknown, which only tightens.
const sendsMax = 65_536

// sendKey is one send: the socket, and where it sent.
type sendKey struct {
	Cookie uint64
	Dst    netip.AddrPort
	Proto  uint8
}

// sentEvent is the newest send of a key: the event as the reader proved it,
// and the kernel's time of the send (ns since boot).
type sentEvent struct {
	ev   sensor.Event
	time uint64
}

// sends holds the newest send with an address of each UDP socket to each
// destination, for the decision deadline. The sensor's reader adds; the
// queue's workers read, and may wait a little for a send the reader has
// not reached yet (the hook writes the record before the packet leaves,
// but the reader may be behind).
type sends struct {
	mu      sync.Mutex
	entries map[sendKey]sentEvent
	added   chan struct{} // closed and replaced on each add
	keep    uint64        // ns: how long an entry counts
}

func newSends(keep time.Duration) *sends {
	return &sends{entries: map[sendKey]sentEvent{}, added: make(chan struct{}), keep: uint64(keep)}
}

// add records a send seen at the kernel time t.
func (s *sends) add(ev sensor.Event, t uint64) {
	k := sendKey{Cookie: ev.Cookie, Dst: netip.AddrPortFrom(ev.IP.Unmap(), ev.Port), Proto: ev.Protocol}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[k]; !ok && len(s.entries) >= sendsMax {
		for key, e := range s.entries {
			if e.time+s.keep < t {
				delete(s.entries, key)
			}
		}
		if len(s.entries) >= sendsMax {
			return
		}
	}
	s.entries[k] = sentEvent{ev: ev, time: t}
	close(s.added)
	s.added = make(chan struct{})
}

// since returns the newest send on cookie to dst made at or after t, and
// waits up to wait for one to come.
func (s *sends) since(cookie uint64, dst netip.AddrPort, proto uint8, t uint64, wait time.Duration) (sensor.Event, bool) {
	k := sendKey{Cookie: cookie, Dst: netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), Proto: proto}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		s.mu.Lock()
		e, ok := s.entries[k]
		added := s.added
		s.mu.Unlock()
		if ok && e.time >= t {
			return e.ev, true
		}
		select {
		case <-added:
		case <-timer.C:
			return sensor.Event{}, false
		}
	}
}
