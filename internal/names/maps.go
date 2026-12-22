package names

import (
	"container/list"
	"net/netip"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bounds of the two maps.
const (
	// MaxAddrs is how many addresses the machine-wide map holds; past it,
	// the address used least recently goes.
	MaxAddrs = 65536
	// NamesPerAddr is how many names the machine-wide map keeps for one
	// address, the newest first.
	NamesPerAddr = 8
	// MaxOwn is how many (process, address) pairs the map of the names each
	// process asked for holds; past it, the pair used least recently goes.
	MaxOwn = 65536
	// extraLife is how long a name is kept past its answer's TTL, and
	// maxLife the longest it is kept at all.
	extraLife = time.Hour
	maxLife   = 24 * time.Hour
)

// life is how long a name from an answer with ttl is kept.
func life(ttl uint32) time.Duration {
	return min(time.Duration(ttl)*time.Second+extraLife, maxLife)
}

type named struct {
	host    string
	ttl     uint32
	expires time.Time
}

type ownKey struct {
	proc sensor.ProcessKey
	ip   netip.Addr
}

// lru is a map with a bound that drops the key used least recently.
type lru[K comparable, V any] struct {
	max   int
	order *list.List // of K, the most recent at the front
	items map[K]*lruItem[V]
}

type lruItem[V any] struct {
	val V
	el  *list.Element
}

func newLRU[K comparable, V any](max int) *lru[K, V] {
	return &lru[K, V]{max: max, order: list.New(), items: make(map[K]*lruItem[V])}
}

func (l *lru[K, V]) get(k K) (V, bool) {
	it, ok := l.items[k]
	if !ok {
		var zero V
		return zero, false
	}
	l.order.MoveToFront(it.el)
	return it.val, true
}

func (l *lru[K, V]) put(k K, v V) {
	if it, ok := l.items[k]; ok {
		it.val = v
		l.order.MoveToFront(it.el)
		return
	}
	if len(l.items) >= l.max {
		if back := l.order.Back(); back != nil {
			delete(l.items, l.order.Remove(back).(K))
		}
	}
	l.items[k] = &lruItem[V]{val: v, el: l.order.PushFront(k)}
}

func (l *lru[K, V]) remove(k K) {
	if it, ok := l.items[k]; ok {
		l.order.Remove(it.el)
		delete(l.items, k)
	}
}

func (l *lru[K, V]) len() int { return len(l.items) }

// Maps are the two maps of names from DNS answers: for each process, the
// name it asked for, for each address of the answer; and machine-wide, the
// names any process asked for, up to NamesPerAddr for each address, the
// newest first. Not safe for use by several goroutines at once.
type Maps struct {
	addrs *lru[netip.Addr, []named]
	own   *lru[ownKey, named]
}

// NewMaps makes empty maps.
func NewMaps() *Maps {
	return &Maps{addrs: newLRU[netip.Addr, []named](MaxAddrs), own: newLRU[ownKey, named](MaxOwn)}
}

// Add records that proc (the zero key: not known) asked for host and got
// addrs, at now.
func (m *Maps) Add(proc sensor.ProcessKey, host string, addrs []Addr, now time.Time) {
	for _, a := range addrs {
		ip := a.IP.Unmap()
		n := named{host: host, ttl: a.TTL, expires: now.Add(life(a.TTL))}
		if proc != (sensor.ProcessKey{}) {
			m.own.put(ownKey{proc, ip}, n)
		}
		old, _ := m.addrs.get(ip)
		list := make([]named, 0, NamesPerAddr)
		list = append(list, n)
		for _, o := range old {
			if o.host != host && o.expires.After(now) && len(list) < NamesPerAddr {
				list = append(list, o)
			}
		}
		m.addrs.put(ip, list)
	}
}

// Names are the names DNS answers gave for ip that are still kept at now:
// first the one proc asked for, marked Own, then the names of the
// machine-wide map, the newest first, each once. Every name is a claim.
func (m *Maps) Names(proc sensor.ProcessKey, ip netip.Addr, now time.Time) []sensor.Name {
	ip = ip.Unmap()
	var out []sensor.Name
	if proc != (sensor.ProcessKey{}) {
		k := ownKey{proc, ip}
		if n, ok := m.own.get(k); ok {
			if n.expires.After(now) {
				out = append(out, sensor.Name{Host: n.host, Own: true, TTL: n.ttl})
			} else {
				m.own.remove(k)
			}
		}
	}
	list, _ := m.addrs.get(ip)
	for _, n := range list {
		if n.expires.After(now) && (len(out) == 0 || !out[0].Own || out[0].Host != n.host) {
			out = append(out, sensor.Name{Host: n.host, TTL: n.ttl})
		}
	}
	return out
}
