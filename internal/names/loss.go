package names

import (
	"net/netip"
	"slices"
	"time"
)

// The bounds of the addresses whose names may be lost.
const (
	// MaxLost is how many addresses the loss set holds. An address that
	// finds it full makes every address "name unknown" instead (the
	// caller's machine-wide window), never "no name".
	MaxLost = 4096
	// maxPending bounds the answers of one read that wait to be judged.
	maxPending = 1024
)

// lossEntry is what one address may lack: the names whose answers gave
// it and were not taken, or any name at all.
type lossEntry struct {
	names []string
	any   bool // more names than NamesPerAddr: only the end of the window clears it
	until time.Time
}

// losses are the addresses whose names may be missing: an answer gave the
// address for a name the tracker did not take. Each stays until a fresh,
// whole answer for the same name gives the address, or MaxLife has passed.
// Not safe for use by several goroutines at once.
type losses struct {
	m map[netip.Addr]*lossEntry
}

func newLosses() *losses { return &losses{m: make(map[netip.Addr]*lossEntry)} }

// add marks ip as perhaps lacking name, from now. It returns false when
// the set is full: the caller must then treat every address as lacking.
func (l *losses) add(ip netip.Addr, name string, now time.Time) bool {
	e, ok := l.m[ip]
	if !ok {
		if len(l.m) >= MaxLost {
			l.prune(now)
		}
		if len(l.m) >= MaxLost {
			return false
		}
		e = &lossEntry{}
		l.m[ip] = e
	}
	e.until = now.Add(MaxLife)
	if !e.any && !slices.Contains(e.names, name) {
		if len(e.names) >= NamesPerAddr {
			e.any, e.names = true, nil
		} else {
			e.names = append(e.names, name)
		}
	}
	return true
}

// clear notes that a whole answer for name gave ip.
func (l *losses) clear(ip netip.Addr, name string) {
	e, ok := l.m[ip]
	if !ok || e.any {
		return
	}
	e.names = slices.DeleteFunc(e.names, func(n string) bool { return n == name })
	if len(e.names) == 0 {
		delete(l.m, ip)
	}
}

// has tells whether ip may lack a name at now.
func (l *losses) has(ip netip.Addr, now time.Time) bool {
	e, ok := l.m[ip]
	if !ok {
		return false
	}
	if !e.until.After(now) {
		delete(l.m, ip)
		return false
	}
	return true
}

func (l *losses) prune(now time.Time) {
	for ip, e := range l.m {
		if !e.until.After(now) {
			delete(l.m, ip)
		}
	}
}

func (l *losses) len() int { return len(l.m) }
