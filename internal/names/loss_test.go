package names

import (
	"net/netip"
	"testing"
	"time"
)

// One program that floods queries takes at most QueriesPerSender places:
// another program's query still waits, and its answer still gives a name.
func TestTrackerFloodKeepsOtherNames(t *testing.T) {
	tr := newTracker()
	for i := range MaxQueries {
		tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: other, Peer: resolver, Payload: query(t, uint16(i), "flood.example.")}, t0)
	}
	tr.Packet(Packet{Out: true, Cookie: 9, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 9, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	if got := hosts(tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0)); len(got) != 1 {
		t.Fatalf("curl's names after a flood %v", got)
	}
	if _, ign := tr.Counts(); ign.TooMany != MaxQueries-QueriesPerSender {
		t.Fatalf("turned away %d, want %d", ign.TooMany, MaxQueries-QueriesPerSender)
	}
	// A socket with no last connect is a sender of its own.
	tr.Packet(Packet{Out: true, Cookie: 10, Netns: hostNS, Peer: resolver, Payload: query(t, 12, "allowed.example.")}, t0)
	if _, ign := tr.Counts(); ign.TooMany != MaxQueries-QueriesPerSender {
		t.Fatal("a socket with no owner was charged to the flood")
	}
	// The flood's places free when its queries end.
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: other, Peer: resolver, Payload: query(t, 60000, "flood.example.")}, t0.Add(queryLife))
	if _, ign := tr.Counts(); ign.TooMany != MaxQueries-QueriesPerSender {
		t.Fatal("ended queries still held the flood's places")
	}
}

// An answer from an address that is not a configured resolver gives no
// name, matches no query, and neither clears nor makes a loss.
func TestTrackerIgnoresAnAnswerNotFromAResolver(t *testing.T) {
	tr := newTracker()
	spoof := netip.MustParseAddrPort("203.0.113.9:53")
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: spoof, Payload: answer(t, 11, "allowed.example.", "198.51.100.66")}, t0)
	if got := tr.Names(curl, netip.MustParseAddr("198.51.100.66"), t0); len(got) != 0 {
		t.Fatalf("a spoofed answer gave %v", got)
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	if got := tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0); len(got) != 1 {
		t.Fatalf("the real answer after a spoofed one gave %v", got)
	}
	if _, ign := tr.Counts(); ign.NotResolver != 1 {
		t.Fatalf("%+v", ign)
	}
	if !tr.Settle(true, t0) || tr.Lost(netip.MustParseAddr("198.51.100.66"), t0) {
		t.Fatal("a spoofed answer made a loss")
	}
}

// After a query is turned away, the answer that matches nothing marks its
// addresses; a fresh whole answer for that name clears only that address;
// the mark ends after MaxLife.
func TestTrackerLossThenFreshAnswer(t *testing.T) {
	tr := newTracker()
	a, b := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.20")
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 1, "allowed.example.", a.String())}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 2, "other.example.", b.String())}, t0)
	if !tr.Settle(true, t0) || !tr.Lost(a, t0) || !tr.Lost(b, t0) || tr.LostAddrs() != 2 {
		t.Fatal("the addresses of answers whose query was turned away are not marked")
	}
	// A fresh answer for another name that gives a does not clear a.
	tr.Packet(Packet{Out: true, Cookie: 6, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 3, "third.example.")}, t0)
	tr.Packet(Packet{Cookie: 6, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 3, "third.example.", a.String())}, t0)
	if !tr.Lost(a, t0) {
		t.Fatal("an answer for another name cleared the loss")
	}
	tr.Packet(Packet{Out: true, Cookie: 7, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 4, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 7, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 4, "allowed.example.", a.String())}, t0)
	if tr.Lost(a, t0) || !tr.Lost(b, t0) {
		t.Fatalf("after a fresh answer: a %v, b %v", tr.Lost(a, t0), tr.Lost(b, t0))
	}
	if tr.Lost(b, t0.Add(MaxLife)) {
		t.Fatal("a loss outlived MaxLife")
	}
	// With no query turned away, an answer that matches nothing marks none.
	tr2 := newTracker()
	tr2.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: resolver, Payload: answer(t, 1, "allowed.example.", a.String())}, t0)
	if !tr2.Settle(false, t0) || tr2.Lost(a, t0) {
		t.Fatal("a stray answer with no turned-away query made a loss")
	}
}

// A query turned away inside the tracker counts as turned away too.
func TestTrackerOwnTurnAwayMarks(t *testing.T) {
	tr := newTracker()
	for i := range QueriesPerSender + 1 {
		tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, uint16(i), "allowed.example.")}, t0)
	}
	// The answer to the query turned away matches nothing.
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, QueriesPerSender, "allowed.example.", "192.0.2.10")}, t0)
	if !tr.Settle(false, t0) || !tr.Lost(netip.MustParseAddr("192.0.2.10"), t0) {
		t.Fatal("the answer of a query the tracker turned away left its address whole")
	}
}

// A full loss set never reads "whole": Settle says so, and the caller
// falls back to the machine-wide window.
func TestTrackerLossSetAtItsCap(t *testing.T) {
	tr := newTracker()
	now := t0
	for i := range MaxLost {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if !tr.lost.add(ip, "x.example", now) {
			t.Fatalf("full at %d", i)
		}
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 1, "allowed.example.", "192.0.2.10")}, now)
	if tr.Settle(true, now) {
		t.Fatal("a full loss set took no more and said nothing")
	}
	// Past MaxLife the old entries make room.
	later := now.Add(MaxLife)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 2, "allowed.example.", "192.0.2.10")}, later)
	if !tr.Settle(true, later) || !tr.Lost(netip.MustParseAddr("192.0.2.10"), later) {
		t.Fatal("ended losses made no room")
	}
	// Too many unmatched answers in one read also say so.
	tr3 := newTracker()
	for i := range maxPending + 1 {
		tr3.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: resolver, Payload: answer(t, uint16(i), "allowed.example.", "192.0.2.10")}, now)
	}
	if tr3.Settle(true, now) {
		t.Fatal("answers past maxPending were let go without a word")
	}
}

// An address with more lost names than NamesPerAddr stays lost until
// MaxLife, whatever answers come.
func TestLossesTooManyNames(t *testing.T) {
	l := newLosses()
	ip := netip.MustParseAddr("192.0.2.10")
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	for _, n := range names {
		l.add(ip, n, t0)
	}
	for _, n := range names {
		l.clear(ip, n)
	}
	if !l.has(ip, t0) {
		t.Fatal("an address with too many lost names was cleared")
	}
	if l.has(ip, t0.Add(MaxLife+time.Second)) {
		t.Fatal("kept past MaxLife")
	}
}

// The time of a machine-wide gap is read and forgotten.
func TestTrackerGap(t *testing.T) {
	tr := newTracker()
	if !tr.GapAt().IsZero() {
		t.Fatal("a gap at start")
	}
	tr.NoteGap(t0)
	if !tr.GapAt().Equal(t0) {
		t.Fatal(tr.GapAt())
	}
	tr.NoteGap(time.Time{})
	if !tr.GapAt().IsZero() {
		t.Fatal("not forgotten")
	}
}
