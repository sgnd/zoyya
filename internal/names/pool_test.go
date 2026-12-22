package names

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// silent never answers: each lookup waits for its context.
type silent struct {
	mu    sync.Mutex
	asked []string
}

func (s *silent) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	s.mu.Lock()
	s.asked = append(s.asked, host)
	s.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

// fixed answers from a table at once; a name it lacks does not exist.
type fixed map[string][]netip.Addr

func (f fixed) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// broken answers with an error that is not "not found".
type broken struct{}

func (broken) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
}

var ip10 = netip.MustParseAddr("192.0.2.10")

// result waits for the one result of a lookup.
func result(t *testing.T, p *Pool) Result {
	t.Helper()
	select {
	case r := <-p.Results():
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
		return Result{}
	}
}

// A lookup that gives the address confirms the pair for the claim's TTL,
// at most an hour; the name is looked up rooted, never with a search
// domain.
func TestPoolConfirms(t *testing.T) {
	p := NewPool(fixed{"allowed.example.": {netip.MustParseAddr("::ffff:192.0.2.10")}})
	ctx := t.Context()
	if s := p.Lookup(ctx, "allowed.example", ip10, curl, 300, t0, t0); s != Started {
		t.Fatalf("start %v", s)
	}
	res := result(t, p)
	if got := p.Apply(res, t0); !slices.Equal(got, []netip.Addr{ip10}) {
		t.Fatalf("settled %v", got)
	}
	if s := p.State("allowed.example", ip10, t0.Add(299*time.Second)); s != Confirmed {
		t.Fatalf("state %v", s)
	}
	if s := p.State("allowed.example", ip10, t0.Add(300*time.Second)); s != Unconfirmed {
		t.Fatalf("state after the TTL %v", s)
	}
	p.Lookup(ctx, "allowed.example", ip10, other, 1<<30, t0, t0)
	p.Apply(result(t, p), t0)
	if p.State("allowed.example", ip10, t0.Add(MaxConfirmedLife)) != Unconfirmed {
		t.Fatal("a confirmation kept past an hour")
	}
	if c := p.Counts(); c.Started != 2 || c.Confirmed != 2 {
		t.Fatalf("counts %+v", c)
	}
	p.Wait()
}

// A failed confirmation is kept 60 s when the resolver answered without
// the address (also "no such host"), 5 s after a timeout or an error, and
// within that time the pair is not looked up again.
func TestPoolKeepsFailures(t *testing.T) {
	tests := []struct {
		name string
		r    Resolver
		life time.Duration
	}{
		{"answered without the address", fixed{"allowed.example.": {netip.MustParseAddr("192.0.2.99")}}, FailedLife},
		{"no such host", fixed{}, FailedLife},
		{"a server error", broken{}, ErrorLife},
		{"a timeout", &silent{}, ErrorLife},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewPool(tt.r)
			p.Lookup(t.Context(), "allowed.example", ip10, curl, 300, time.Now(), t0)
			p.Apply(result(t, p), t0)
			if s := p.State("allowed.example", ip10, t0.Add(tt.life-time.Nanosecond)); s != Failed {
				t.Fatalf("state %v before %v", s, tt.life)
			}
			if s := p.Lookup(t.Context(), "allowed.example", ip10, other, 300, t0, t0.Add(tt.life-time.Second)); s != Known {
				t.Fatalf("a failed pair was looked up again: %v", s)
			}
			if s := p.State("allowed.example", ip10, t0.Add(tt.life)); s != Unconfirmed {
				t.Fatalf("state %v after %v", s, tt.life)
			}
			p.Wait()
		})
	}
}

// Against a resolver that never answers: at most MaxLookups at once and a
// request past them is turned away at once, one lookup per name with the
// later requests joined to it, at most LookupsPerProcess per process in a
// second, each lookup ends at LookupTime after its connection arrived, and
// no goroutine is left after the stop.
func TestPoolBoundsAndStops(t *testing.T) {
	before := runtime.NumGoroutine()
	r := &silent{}
	p := NewPool(r)
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	far := now.Add(time.Hour) // these lookups end only with ctx
	for i := range MaxLookups {
		proc := sensor.ProcessKey{PID: uint32(100 + i), Start: 1}
		if s := p.Lookup(ctx, string(rune('a'+i))+".example", ip10, proc, 60, far, now); s != Started {
			t.Fatalf("lookup %d: %v", i, s)
		}
	}
	if s := p.Lookup(ctx, "a.example", netip.MustParseAddr("192.0.2.11"), curl, 60, far, now); s != Joined {
		t.Fatalf("a second request for a name in flight: %v", s)
	}
	if s := p.Lookup(ctx, "z.example", ip10, curl, 60, far, now); s != Full {
		t.Fatalf("a request past the bound: %v", s)
	}
	// At the stop a lookup ends without a result when nobody reads it.
	cancel()
	p.Wait()
	noGoroutineLeft(t, before)
	if c := p.Counts(); c.Started != MaxLookups || c.Full != 1 {
		t.Fatalf("counts %+v", c)
	}

	q := NewPool(&silent{})
	start := time.Now()
	for i := range LookupsPerProcess {
		if s := q.Lookup(t.Context(), string(rune('a'+i))+".example", ip10, curl, 60, start, start); s != Started {
			t.Fatalf("lookup %d of one process: %v", i, s)
		}
	}
	if s := q.Lookup(t.Context(), "e.example", ip10, curl, 60, start, start); s != TooOften {
		t.Fatalf("a fifth lookup in a second: %v", s)
	}
	for range LookupsPerProcess {
		q.Apply(result(t, q), time.Now())
	}
	if took := time.Since(start); took < LookupTime || took > LookupTime+2*time.Second {
		t.Fatalf("the lookups ended after %v, want %v from the arrival", took, LookupTime)
	}
	if s := q.Lookup(t.Context(), "e.example", ip10, curl, 60, start, start.Add(time.Second)); s != Started {
		t.Fatalf("a lookup a second later: %v", s)
	}
	q.Apply(result(t, q), time.Now())
	q.Wait()
	if c := q.Counts(); c.TooOften != 1 {
		t.Fatalf("counts %+v", c)
	}
}

// noGoroutineLeft waits up to a second for the goroutines to be back at
// before: a goroutine that called Done may still be on its way out.
func noGoroutineLeft(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after the stop, %d before", runtime.NumGoroutine(), before)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A result that no lookup in flight asked for changes nothing.
func TestPoolApplyUnasked(t *testing.T) {
	p := NewPool(fixed{})
	if got := p.Apply(Result{Name: "a.example", Addrs: []netip.Addr{ip10}}, t0); got != nil {
		t.Fatalf("settled %v", got)
	}
	if p.State("a.example", ip10, t0) != Unconfirmed {
		t.Fatal("a result nobody asked for confirmed a pair")
	}
}

// A claim with TTL 0 that the lookup confirms is still confirmed, for
// MinConfirmedLife: a caching resolver hands out a TTL near 0 before the
// record ends, and some zones serve 0.
func TestPoolConfirmationOfATTLOfZero(t *testing.T) {
	p := NewPool(fixed{"allowed.example.": {ip10}})
	if s := p.Lookup(t.Context(), "allowed.example", ip10, curl, 0, t0, t0); s != Started {
		t.Fatalf("start %v", s)
	}
	if got := p.Apply(result(t, p), t0); !slices.Equal(got, []netip.Addr{ip10}) {
		t.Fatalf("confirmed %v", got)
	}
	if s := p.State("allowed.example", ip10, t0.Add(MinConfirmedLife-time.Second)); s != Confirmed {
		t.Fatalf("state %v before the floor", s)
	}
	if s := p.State("allowed.example", ip10, t0.Add(MinConfirmedLife)); s != Unconfirmed {
		t.Fatalf("state %v at the floor", s)
	}
	p.Wait()
}
