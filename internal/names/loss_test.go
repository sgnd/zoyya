package names

import (
	"net/netip"
	"testing"
	"time"
)

const (
	alice = 1000
	bob   = 1001
)

// One account that floods queries takes at most QueriesPerAccount places:
// another account's query still waits and its answer gives a name. Only
// the flooding account is marked, and forking (another process of the same
// account) gains it nothing.
func TestTrackerFloodStaysWithItsAccount(t *testing.T) {
	tr := newTracker()
	for i := range MaxQueries {
		proc := other
		proc.PID += uint32(i) // a new process each time: one account
		tr.Packet(Packet{Out: true, Cookie: uint64(100 + i), Netns: hostNS, Owner: proc, UID: bob, Peer: resolver,
			Payload: query(t, uint16(i), "flood.example.")}, t0)
	}
	tr.Packet(Packet{Out: true, Cookie: 9, Netns: hostNS, Owner: curl, UID: alice, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 9, Netns: hostNS, Owner: curl, UID: alice, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	if got := hosts(tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0)); len(got) != 1 {
		t.Fatalf("alice's names after bob's flood %v", got)
	}
	if _, ign := tr.Counts(); ign.TooMany != MaxQueries-QueriesPerAccount {
		t.Fatalf("turned away %d, want %d", ign.TooMany, MaxQueries-QueriesPerAccount)
	}
	l := tr.Losses()
	if !l.Lost(bob, t0) || l.Lost(alice, t0) {
		t.Fatalf("bob lost %v, alice lost %v; want true, false", l.Lost(bob, t0), l.Lost(alice, t0))
	}
	if c, others := l.Counts(); c[WhyQueries] != 1 || others {
		t.Fatalf("counts %v, others %v", c, others)
	}
	// The flood's places free when its queries end.
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: other, UID: bob, Peer: resolver, Payload: query(t, 60000, "flood.example.")}, t0.Add(queryLife))
	if _, ign := tr.Counts(); ign.TooMany != MaxQueries-QueriesPerAccount {
		t.Fatal("ended queries still held the flood's places")
	}
}

// An answer from an address that is not a configured resolver gives no
// name and marks no account.
func TestTrackerIgnoresAnAnswerNotFromAResolver(t *testing.T) {
	tr := newTracker()
	spoof := netip.MustParseAddrPort("203.0.113.9:53")
	ip := netip.MustParseAddr("198.51.100.66")
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, UID: alice, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, UID: alice, Peer: spoof, Payload: answer(t, 11, "allowed.example.", ip.String())}, t0)
	if got := tr.Names(curl, ip, t0); len(got) != 0 {
		t.Fatalf("a spoofed answer gave %v", got)
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, UID: alice, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	if got := tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0); len(got) != 1 {
		t.Fatalf("the real answer after a spoofed one gave %v", got)
	}
	if _, ign := tr.Counts(); ign.NotResolver != 1 {
		t.Fatalf("%+v", ign)
	}
	if tr.Losses().Lost(alice, t0) {
		t.Fatal("a spoofed answer marked the account")
	}
}

// A mark lasts MaxLife after the account's last loss; a later loss makes
// it last longer; Prune keeps the counts to live marks.
func TestLossesLastMaxLife(t *testing.T) {
	l := NewLosses()
	l.Lose(alice, WhyOver, t0)
	l.Lose(alice, WhyFull, t0.Add(time.Hour))
	if !l.Lost(alice, t0.Add(MaxLife)) || l.Lost(alice, t0.Add(time.Hour+MaxLife)) {
		t.Fatal("the mark has the wrong life")
	}
	if c, _ := l.Counts(); c[WhyFull] != 1 || c[WhyOver] != 0 {
		t.Fatalf("counts %v", c)
	}
	l.Prune(t0.Add(time.Hour + MaxLife))
	if c, _ := l.Counts(); c != [NumWhy]int{} {
		t.Fatalf("expired marks counted: %v", c)
	}
}

// The accounts the kernel kept in its shared slot are marked together;
// the accounts it keeps on their own are not.
func TestLossesOthers(t *testing.T) {
	l := NewLosses()
	l.LoseOthers(map[uint32]bool{alice: true}, WhyFull, t0)
	if l.Lost(alice, t0) || !l.Lost(bob, t0) {
		t.Fatal("others: alice is kept apart, bob shares the slot")
	}
	if _, others := l.Counts(); !others {
		t.Fatal("doctor does not see the other accounts")
	}
	if l.Lost(bob, t0.Add(MaxLife)) {
		t.Fatal("kept past MaxLife")
	}
}

// The marks are bounded: an account past MaxMarked counts with the other
// accounts, never with nobody, and no account already marked loses its
// mark.
func TestLossesAtTheirBound(t *testing.T) {
	l := NewLosses()
	for uid := range uint32(MaxMarked) {
		l.Lose(uid, WhyOver, t0)
	}
	l.Lose(MaxMarked+5, WhyOver, t0)
	if !l.Lost(MaxMarked+5, t0) || !l.Lost(0, t0) || !l.Lost(MaxMarked-1, t0) {
		t.Fatal("an account at the bound reads whole")
	}
	if len(l.marked) > MaxMarked {
		t.Fatalf("%d marks", len(l.marked))
	}
}

func TestWhyText(t *testing.T) {
	seen := map[string]bool{}
	for w := range NumWhy {
		seen[w.Text()] = true
	}
	if len(seen) != int(NumWhy) {
		t.Fatalf("reasons share a text: %v", seen)
	}
}
