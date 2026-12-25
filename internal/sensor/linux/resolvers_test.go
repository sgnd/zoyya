package linux

import (
	"net/netip"
	"testing"
	"time"
)

// The resolvers allow-dns lets through are read at most every
// resolversEvery, and a read that finds none keeps none: a resolver the
// files no longer name is no longer let through.
func TestTheResolverSetReadsAgainAfterItsTime(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("::ffff:198.51.100.53")
	reads, give := 0, []netip.Addr{a}
	r := resolverSet{read: func() []netip.Addr { reads++; return give }, now: func() time.Time { return now }}
	if !r.Has(a) || r.Has(b.Unmap()) || reads != 1 {
		t.Fatalf("first read: has a %v, b %v, reads %d", r.Has(a), r.Has(b.Unmap()), reads)
	}
	give = []netip.Addr{b}
	now = now.Add(resolversEvery - time.Second)
	if !r.Has(a) || reads != 1 {
		t.Fatal("read again before its time")
	}
	now = now.Add(2 * time.Second)
	if r.Has(a) || !r.Has(b.Unmap()) || reads != 2 {
		t.Fatalf("after its time: has a %v, b %v, reads %d", r.Has(a), r.Has(b.Unmap()), reads)
	}
	if !r.Has(netip.MustParseAddr("198.51.100.53").WithZone("")) {
		t.Fatal("a mapped resolver is not found by its IPv4 address")
	}
	give = nil
	now = now.Add(resolversEvery)
	if r.Has(b.Unmap()) {
		t.Fatal("a resolver the files no longer name is still let through")
	}
}
