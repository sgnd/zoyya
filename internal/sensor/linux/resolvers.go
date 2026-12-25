package linux

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// resolverSet is the machine's resolvers as allow-dns judges them, read
// again at most every resolversEvery. Safe for use by several goroutines
// at once.
type resolverSet struct {
	read func() []netip.Addr
	now  func() time.Time

	mu    sync.Mutex
	at    time.Time
	read1 bool
	addrs []netip.Addr // unmapped
}

// Has tells whether ip is one of the resolvers.
func (r *resolverSet) Has(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); !r.read1 || now.Sub(r.at) >= resolversEvery {
		r.read1, r.at, r.addrs = true, now, r.addrs[:0]
		for _, a := range r.read() {
			r.addrs = append(r.addrs, a.WithZone("").Unmap())
		}
	}
	return slices.Contains(r.addrs, ip)
}
