package names

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bounds of the confirming lookups.
const (
	// MaxLookups is how many lookups run at once. A request that finds
	// them all running is not queued: its name stays unconfirmed.
	MaxLookups = 8
	// LookupsPerProcess is how many lookups one process may start in one
	// second; past it, its names stay unconfirmed.
	LookupsPerProcess = 4
	// LookupTime is how long a lookup may take, from the arrival of the
	// connection that asked for it.
	LookupTime = 500 * time.Millisecond
	// FailedLife is how long a failed confirmation is kept when the
	// resolver answered and the address was not in its answer, and
	// ErrorLife when the lookup timed out or the resolver gave an error.
	FailedLife = 60 * time.Second
	ErrorLife  = 5 * time.Second
	// MinConfirmedLife and MaxConfirmedLife bound how long a confirmation
	// is kept: the claim's TTL, at least a minute (a caching resolver hands
	// out a TTL near 0 before the record ends, and some zones serve 0), at
	// most an hour.
	MinConfirmedLife = time.Minute
	MaxConfirmedLife = time.Hour
	// maxCached bounds each cache of name and address pairs, and
	// maxProcesses the processes whose rate is kept.
	maxCached    = 65536
	maxProcesses = 4096
)

// Resolver looks up the addresses of a host. *net.Resolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// State is what is known of one name and address pair.
type State uint8

// The states of a pair. The zero value is unconfirmed.
const (
	// Unconfirmed: no lookup said yet whether the name has the address.
	Unconfirmed State = iota
	// Confirmed: zoyyad's own lookup of the name gave the address.
	Confirmed
	// Failed: zoyyad's own lookup did not give the address, and the pair
	// is not looked up again until its failure ends.
	Failed
)

// Start is what came of a request for a lookup.
type Start uint8

// The answers of Lookup.
const (
	// Started: a lookup of the name started for this request.
	Started Start = iota
	// Joined: a lookup of the name runs already; its result answers this
	// request too.
	Joined
	// Known: the pair is confirmed, or failed, already: no lookup is needed.
	Known
	// Full: MaxLookups run already.
	Full
	// TooOften: the process started LookupsPerProcess lookups in the last
	// second.
	TooOften
)

// Result is the outcome of one lookup of a name.
type Result struct {
	Name  string
	Addrs []netip.Addr
	Err   error
}

// Counts are what the lookups did since zoyyad started.
type Counts struct {
	Started   uint64 `json:"started"`
	Confirmed uint64 `json:"confirmed"` // pairs the lookup confirmed
	Failed    uint64 `json:"failed"`    // pairs: the resolver answered without the address
	Errors    uint64 `json:"errors"`    // pairs: the lookup timed out or the resolver gave an error
	Full      uint64 `json:"full"`      // requests turned away: MaxLookups ran
	TooOften  uint64 `json:"too_often"` // requests turned away: the process asked too often
}

type pair struct {
	name string
	ip   netip.Addr
}

type flight struct {
	ips []netip.Addr
	ttl uint32 // the longest TTL of the claims that asked
}

type rate struct {
	since time.Time
	n     int
}

// Pool runs the lookups that confirm names, beside the loop that decides,
// which never waits on them: a request starts a lookup or is turned away
// at once, and each lookup sends its one result to Results. A confirmed
// pair is kept for its claim's TTL, within MinConfirmedLife and
// MaxConfirmedLife; a failed one for FailedLife or ErrorLife. The methods other than Counts and Wait are
// for one goroutine, the loop that owns the pool.
type Pool struct {
	r       Resolver
	results chan Result
	wg      sync.WaitGroup

	inflight  map[string]*flight
	confirmed map[pair]time.Time
	failed    map[pair]time.Time
	rates     map[sensor.ProcessKey]rate

	started, confirmedN, failedN, errorsN, full, tooOften atomic.Uint64
}

// NewPool makes a pool that looks names up with r.
func NewPool(r Resolver) *Pool {
	return &Pool{r: r, results: make(chan Result, MaxLookups), inflight: make(map[string]*flight),
		confirmed: make(map[pair]time.Time), failed: make(map[pair]time.Time), rates: make(map[sensor.ProcessKey]rate)}
}

// Results is where each lookup sends its one result. The channel holds as
// many results as lookups may run, so a lookup never waits to send.
func (p *Pool) Results() <-chan Result { return p.results }

// State is what is known of the pair at now.
func (p *Pool) State(name string, ip netip.Addr, now time.Time) State {
	k := pair{name, ip.Unmap()}
	if t, ok := p.confirmed[k]; ok {
		if t.After(now) {
			return Confirmed
		}
		delete(p.confirmed, k)
	}
	if t, ok := p.failed[k]; ok {
		if t.After(now) {
			return Failed
		}
		delete(p.failed, k)
	}
	return Unconfirmed
}

// Lookup asks that name be looked up to confirm ip, for proc, whose
// connection arrived at arrived; ttl is the TTL of the claim. The lookup
// ends LookupTime after arrived, or when ctx ends.
func (p *Pool) Lookup(ctx context.Context, name string, ip netip.Addr, proc sensor.ProcessKey, ttl uint32, arrived, now time.Time) Start {
	ip = ip.Unmap()
	if p.State(name, ip, now) != Unconfirmed {
		return Known
	}
	if f, ok := p.inflight[name]; ok {
		if !slices.Contains(f.ips, ip) {
			f.ips = append(f.ips, ip)
		}
		f.ttl = max(f.ttl, ttl)
		return Joined
	}
	r := p.rates[proc]
	if now.Sub(r.since) >= time.Second {
		r = rate{since: now}
	}
	if r.n >= LookupsPerProcess {
		p.tooOften.Add(1)
		return TooOften
	}
	if len(p.inflight) >= MaxLookups {
		p.full.Add(1)
		return Full
	}
	r.n++
	p.keepRate(proc, r, now)
	p.inflight[name] = &flight{ips: []netip.Addr{ip}, ttl: ttl}
	p.started.Add(1)
	p.wg.Go(func() {
		lctx, cancel := context.WithDeadline(ctx, arrived.Add(LookupTime))
		defer cancel()
		// The final dot: the name as asked, never with a search domain.
		addrs, err := p.r.LookupNetIP(lctx, "ip", name+".")
		select {
		case p.results <- Result{Name: name, Addrs: addrs, Err: err}:
		case <-ctx.Done():
		}
	})
	return Started
}

func (p *Pool) keepRate(proc sensor.ProcessKey, r rate, now time.Time) {
	if _, ok := p.rates[proc]; !ok && len(p.rates) >= maxProcesses {
		for k, v := range p.rates {
			if now.Sub(v.since) >= time.Second {
				delete(p.rates, k)
			}
		}
		if len(p.rates) >= maxProcesses {
			// Every process kept asked in the last second: forget one, which
			// can only let it start one lookup more than its share.
			for k := range p.rates {
				delete(p.rates, k)
				break
			}
		}
	}
	p.rates[proc] = r
}

// Apply takes the result of a lookup into the caches, at now, and frees
// its place. It returns the addresses asked for that the lookup gave: the
// pairs it confirmed.
func (p *Pool) Apply(res Result, now time.Time) []netip.Addr {
	f, ok := p.inflight[res.Name]
	if !ok {
		return nil
	}
	delete(p.inflight, res.Name)
	got := make([]netip.Addr, 0, len(res.Addrs))
	for _, a := range res.Addrs {
		got = append(got, a.Unmap())
	}
	answered := res.Err == nil
	var de *net.DNSError
	if errors.As(res.Err, &de) && de.IsNotFound {
		answered = true
	}
	keep := min(max(time.Duration(f.ttl)*time.Second, MinConfirmedLife), MaxConfirmedLife)
	var confirmed []netip.Addr
	for _, ip := range f.ips {
		k := pair{res.Name, ip}
		switch {
		case slices.Contains(got, ip):
			p.confirmedN.Add(1)
			confirmed = append(confirmed, ip)
			put(p.confirmed, k, now.Add(keep), now)
		case answered:
			p.failedN.Add(1)
			put(p.failed, k, now.Add(FailedLife), now)
		default:
			p.errorsN.Add(1)
			put(p.failed, k, now.Add(ErrorLife), now)
		}
	}
	return confirmed
}

// put keeps k until until in m, within maxCached. A full cache drops what
// ended; when it is still full, the pair is not kept, which only means a
// later lookup.
func put(m map[pair]time.Time, k pair, until, now time.Time) {
	if _, ok := m[k]; !ok && len(m) >= maxCached {
		for x, t := range m {
			if !t.After(now) {
				delete(m, x)
			}
		}
		if len(m) >= maxCached {
			return
		}
	}
	m[k] = until
}

// Wait waits until every lookup has ended. The lookups end when the ctx
// they were started with ends, or at their own deadline.
func (p *Pool) Wait() { p.wg.Wait() }

// Counts are what the lookups did so far. It may be called from any
// goroutine.
func (p *Pool) Counts() Counts {
	return Counts{Started: p.started.Load(), Confirmed: p.confirmedN.Load(), Failed: p.failedN.Load(),
		Errors: p.errorsN.Load(), Full: p.full.Load(), TooOften: p.tooOften.Load()}
}
