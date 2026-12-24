package names

import (
	"net/netip"
	"slices"
	"time"
)

// The bounds of the addresses whose names may be lost, and of the programs
// whose every address may lack a name.
const (
	// MaxLost is how many addresses the loss set holds.
	MaxLost = 4096
	// LostPerSender is how many of them one sender's turned-away queries
	// may mark. A sender past it, or one that finds the set full, has every
	// address of its own connects read "name unknown" instead.
	LostPerSender = 256
	// MaxSaturated is how many senders may be in that state. Only when more
	// senders than that lose names at once does every address of every
	// program read "name unknown" (the machine-wide window).
	MaxSaturated = 1024
)

// lossEntry is what one address may lack: the names whose answers gave
// it and were not taken, or any name at all.
type lossEntry struct {
	names []string
	any   bool // more names than NamesPerAddr: only the end of the window clears it
	by    senderKey
	until time.Time
}

// losses are the addresses whose names may be missing, and the senders
// whose every address may. An address stays until a fresh, whole answer
// for the same name gives it, or MaxLife has passed; a sender until
// MaxLife after its last loss. Not safe for use by several goroutines at
// once.
type losses struct {
	m         map[netip.Addr]*lossEntry
	share     map[senderKey]int // entries of m by the sender that made them
	saturated map[senderKey]time.Time
}

func newLosses() *losses {
	return &losses{m: make(map[netip.Addr]*lossEntry), share: make(map[senderKey]int),
		saturated: make(map[senderKey]time.Time)}
}

// add marks ip as perhaps lacking name, from now, for a loss of by. When
// by has used its share, or the set is full, by itself is marked instead.
// It returns false only when that fails too: then any address of any
// program may lack a name.
func (l *losses) add(ip netip.Addr, name string, by senderKey, now time.Time) bool {
	if until, ok := l.saturated[by]; ok && until.After(now) {
		l.saturated[by] = now.Add(MaxLife)
		return true
	}
	e, ok := l.m[ip]
	if !ok {
		if len(l.m) >= MaxLost || l.share[by] >= LostPerSender {
			l.prune(now)
		}
		if len(l.m) >= MaxLost || l.share[by] >= LostPerSender {
			return l.saturate(by, now)
		}
		e = &lossEntry{by: by}
		l.m[ip] = e
		l.share[by]++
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

func (l *losses) saturate(by senderKey, now time.Time) bool {
	if _, ok := l.saturated[by]; !ok && len(l.saturated) >= MaxSaturated {
		l.prune(now)
		if len(l.saturated) >= MaxSaturated {
			return false
		}
	}
	l.saturated[by] = now.Add(MaxLife)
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
		l.remove(ip, e)
	}
}

func (l *losses) remove(ip netip.Addr, e *lossEntry) {
	delete(l.m, ip)
	if l.share[e.by]--; l.share[e.by] <= 0 {
		delete(l.share, e.by)
	}
}

// has tells whether ip may lack a name at now.
func (l *losses) has(ip netip.Addr, now time.Time) bool {
	e, ok := l.m[ip]
	if !ok {
		return false
	}
	if !e.until.After(now) {
		l.remove(ip, e)
		return false
	}
	return true
}

// hasSender tells whether every address of by may lack a name at now.
func (l *losses) hasSender(by senderKey, now time.Time) bool {
	until, ok := l.saturated[by]
	if ok && !until.After(now) {
		delete(l.saturated, by)
		return false
	}
	return ok
}

// prune drops what ended by now.
func (l *losses) prune(now time.Time) {
	for ip, e := range l.m {
		if !e.until.After(now) {
			l.remove(ip, e)
		}
	}
	for k, until := range l.saturated {
		if !until.After(now) {
			delete(l.saturated, k)
		}
	}
}
