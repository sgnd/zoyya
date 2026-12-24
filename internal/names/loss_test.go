package names

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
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
	ip := netip.MustParseAddr("198.51.100.66")
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: spoof, Turned: true, Payload: answer(t, 11, "allowed.example.", ip.String())}, t0)
	if got := tr.Names(curl, ip, t0); len(got) != 0 {
		t.Fatalf("a spoofed answer gave %v", got)
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	if got := tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0); len(got) != 1 {
		t.Fatalf("the real answer after a spoofed one gave %v", got)
	}
	if _, ign := tr.Counts(); ign.NotResolver != 1 {
		t.Fatalf("%+v", ign)
	}
	if tr.Lost(curl, 5, ip, t0) {
		t.Fatal("a spoofed answer made a loss")
	}
}

// turnedAnswer is an answer to owner on cookie that the kernel marks as
// following a dropped query of its sender.
func turnedAnswer(t *testing.T, owner sensor.ProcessKey, cookie uint64, id uint16, name, ip string) Packet {
	return Packet{Cookie: cookie, Netns: hostNS, Owner: owner, Peer: resolver, Turned: true, Payload: answer(t, id, name, ip)}
}

// An answer that follows a dropped query of its sender marks its
// addresses; a fresh whole answer for that name clears only that address;
// the mark ends after MaxLife.
func TestTrackerLossThenFreshAnswer(t *testing.T) {
	tr := newTracker()
	a, b := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.20")
	tr.Packet(turnedAnswer(t, other, 5, 1, "allowed.example.", a.String()), t0)
	tr.Packet(turnedAnswer(t, other, 5, 2, "other.example.", b.String()), t0)
	if !tr.Lost(curl, 9, a, t0) || !tr.Lost(curl, 9, b, t0) {
		t.Fatal("the addresses of answers whose query was turned away are not marked")
	}
	if n, _ := tr.LostCounts(); n != 2 {
		t.Fatalf("%d lost addresses", n)
	}
	// A fresh answer for another name that gives a does not clear a.
	tr.Packet(Packet{Out: true, Cookie: 6, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 3, "third.example.")}, t0)
	tr.Packet(Packet{Cookie: 6, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 3, "third.example.", a.String())}, t0)
	if !tr.Lost(curl, 9, a, t0) {
		t.Fatal("an answer for another name cleared the loss")
	}
	tr.Packet(Packet{Out: true, Cookie: 7, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 4, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 7, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 4, "allowed.example.", a.String())}, t0)
	if tr.Lost(curl, 9, a, t0) || !tr.Lost(curl, 9, b, t0) {
		t.Fatalf("after a fresh answer: a %v, b %v", tr.Lost(curl, 9, a, t0), tr.Lost(curl, 9, b, t0))
	}
	if tr.Lost(curl, 9, b, t0.Add(MaxLife)) {
		t.Fatal("a loss outlived MaxLife")
	}
	// An unmatched answer whose sender lost no query marks nothing.
	tr2 := newTracker()
	tr2.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 1, "allowed.example.", a.String())}, t0)
	if tr2.Lost(curl, 5, a, t0) {
		t.Fatal("a stray answer with no turned-away query made a loss")
	}
}

// A query turned away inside the tracker marks the answer that follows,
// for queryLife; another sender's stray answer meanwhile marks nothing.
func TestTrackerOwnTurnAwayMarks(t *testing.T) {
	tr := newTracker()
	for i := range QueriesPerSender + 1 {
		tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, uint16(i), "allowed.example.")}, t0)
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, QueriesPerSender, "allowed.example.", "192.0.2.10")}, t0)
	if !tr.Lost(other, 1, netip.MustParseAddr("192.0.2.10"), t0) {
		t.Fatal("the answer of a query the tracker turned away left its address whole")
	}
	tr.Packet(Packet{Cookie: 8, Netns: hostNS, Owner: other, Peer: resolver, Payload: answer(t, 1, "allowed.example.", "192.0.2.30")}, t0)
	if tr.Lost(other, 8, netip.MustParseAddr("192.0.2.30"), t0) {
		t.Fatal("another sender's stray answer was charged to the turn-away")
	}
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 999, "allowed.example.", "192.0.2.40")}, t0.Add(queryLife))
	if tr.Lost(curl, 5, netip.MustParseAddr("192.0.2.40"), t0.Add(queryLife)) {
		t.Fatal("a turn-away marked answers past queryLife")
	}
}

// One program that floods past its share marks only its own connects
// "name unknown": no machine-wide gap, other programs keep whole names.
func TestTrackerFloodPastItsShareStaysWithIt(t *testing.T) {
	tr := newTracker()
	for i := range 3 * MaxLost {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		tr.Packet(turnedAnswer(t, other, 5, uint16(i), "flood.example.", ip.String()), t0)
	}
	if at, _ := tr.GapAt(); !at.IsZero() {
		t.Fatal("one program's flood made a machine-wide gap")
	}
	addrs, senders := tr.LostCounts()
	if addrs != LostPerSender || senders != 1 {
		t.Fatalf("%d addresses, %d senders; want %d and 1", addrs, senders, LostPerSender)
	}
	fresh := netip.MustParseAddr("192.0.2.10")
	if !tr.Lost(other, 5, fresh, t0) {
		t.Fatal("the flooder's connect to an address it never asked for reads whole")
	}
	if tr.Lost(curl, 9, fresh, t0) {
		t.Fatal("another program's connect lost its whole names")
	}
	// The flooder's mark lasts MaxLife after its last loss.
	if !tr.Lost(other, 5, fresh, t0.Add(MaxLife-time.Second)) || tr.Lost(other, 5, fresh, t0.Add(MaxLife)) {
		t.Fatal("the flooder's mark has the wrong life")
	}
	// A socket with no last connect is a sender of its own.
	for i := range LostPerSender + 1 {
		ip := netip.AddrFrom4([4]byte{11, 0, byte(i >> 8), byte(i)})
		tr.Packet(turnedAnswer(t, sensor.ProcessKey{}, 77, uint16(i), "flood.example.", ip.String()), t0)
	}
	if !tr.Lost(curl, 77, fresh, t0) || tr.Lost(curl, 9, fresh, t0) {
		t.Fatal("a socket past its share is not marked on its own")
	}
}

// Only losses spread over more than MaxSaturated programs make the
// machine-wide gap, and doctor gets the reason.
func TestTrackerManyProgramsFallBack(t *testing.T) {
	tr := newTracker()
	n := 0
	for p := range MaxSaturated + MaxLost/LostPerSender + 1 {
		proc := sensor.ProcessKey{PID: uint32(1000 + p), Start: 1}
		for i := range LostPerSender + 1 {
			ip := netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
			n++
			tr.Packet(turnedAnswer(t, proc, 5, uint16(i), "flood.example.", ip.String()), t0)
		}
	}
	at, why := tr.GapAt()
	if !at.Equal(t0) || why != GapManySenders {
		t.Fatalf("gap %v %q", at, why)
	}
	if !strings.Contains(GapManySenders, strconv.Itoa(MaxSaturated)) {
		t.Fatalf("the reason %q does not name the bound %d", GapManySenders, MaxSaturated)
	}
}

// An address with more lost names than NamesPerAddr stays lost until
// MaxLife, whatever answers come.
func TestLossesTooManyNames(t *testing.T) {
	l := newLosses()
	ip := netip.MustParseAddr("192.0.2.10")
	by := senderKey{proc: curl}
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	for _, n := range names {
		l.add(ip, n, by, t0)
	}
	for _, n := range names {
		l.clear(ip, n)
	}
	if !l.has(ip, t0) {
		t.Fatal("an address with too many lost names was cleared")
	}
	if l.has(ip, t0.Add(MaxLife+time.Second)) || l.share[by] != 0 {
		t.Fatal("kept past MaxLife, or its share not given back")
	}
}

// Prune keeps the counts doctor reads to live losses.
func TestTrackerPruneCountsLiveOnly(t *testing.T) {
	tr := newTracker()
	tr.Packet(turnedAnswer(t, other, 5, 1, "allowed.example.", "192.0.2.10"), t0)
	tr.Prune(t0.Add(MaxLife))
	if a, s := tr.LostCounts(); a != 0 || s != 0 {
		t.Fatalf("expired losses counted: %d %d", a, s)
	}
}

// The time of a machine-wide gap is read with its reason, and forgotten.
func TestTrackerGap(t *testing.T) {
	tr := newTracker()
	if at, _ := tr.GapAt(); !at.IsZero() {
		t.Fatal("a gap at start")
	}
	tr.NoteGap(t0, GapRing)
	if at, why := tr.GapAt(); !at.Equal(t0) || why != GapRing {
		t.Fatal(at, why)
	}
	tr.NoteGap(time.Time{}, "")
	if at, _ := tr.GapAt(); !at.IsZero() {
		t.Fatal("not forgotten")
	}
}
