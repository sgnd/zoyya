package names

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/net/dns/dnsmessage"
)

const hostNS = 4026531840

var (
	resolver = netip.MustParseAddrPort("127.0.0.53:53")
	curl     = sensor.ProcessKey{PID: 42, Start: 12_340_000_000}
	other    = sensor.ProcessKey{PID: 77, Start: 99_000_000_000}
	t0       = time.Unix(1_000_000, 0)
)

func newTracker() *Tracker {
	t := NewTracker(hostNS)
	t.SetResolvers([]netip.Addr{resolver.Addr()})
	return t
}

func answer(t testing.TB, id uint16, qname, ip string) []byte {
	return message(t, id, qname, dnsmessage.TypeA, true, dnsmessage.RCodeSuccess, rr{qname, dnsmessage.TypeA, ip, 300})
}

func hosts(ns []sensor.Name) []string {
	var out []string
	for _, n := range ns {
		out = append(out, fmt.Sprintf("%s own=%v", n.Host, n.Own))
	}
	return out
}

// A query from the host namespace to a configured resolver and its answer
// on the same socket give the name: to the process of the socket's last
// connect as its own, and machine-wide.
func TestTrackerTakesAMatchedAnswer(t *testing.T) {
	tr := newTracker()
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: answer(t, 11, "allowed.example.", "192.0.2.10")}, t0)
	ip := netip.MustParseAddr("192.0.2.10")
	if got := hosts(tr.Names(curl, ip, t0)); !slices.Equal(got, []string{"allowed.example own=true"}) {
		t.Fatalf("curl's names %v", got)
	}
	if got := hosts(tr.Names(other, netip.MustParseAddr("::ffff:192.0.2.10"), t0)); !slices.Equal(got, []string{"allowed.example own=false"}) {
		t.Fatalf("another process's names %v", got)
	}
	if n, ign := tr.Counts(); n != 1 || ign != (Ignored{}) {
		t.Fatalf("counts %d %+v", n, ign)
	}
}

// Each answer that is not evidence gives no name, and is counted by why.
func TestTrackerIgnoresWhatIsNotEvidence(t *testing.T) {
	forged := netip.MustParseAddrPort("127.0.0.2:53")
	tests := []struct {
		name string
		ans  Packet
		why  func(Ignored) uint64
	}{
		{"an answer from a host that is not a resolver", Packet{Cookie: 5, Netns: hostNS, Peer: forged},
			func(i Ignored) uint64 { return i.NotResolver }},
		{"an answer from a resolver's address but another port", Packet{Cookie: 5, Netns: hostNS, Peer: netip.MustParseAddrPort("127.0.0.53:5353")},
			func(i Ignored) uint64 { return i.NotResolver }},
		{"an answer to a socket of another network namespace", Packet{Cookie: 5, Netns: hostNS + 1, Peer: resolver},
			func(i Ignored) uint64 { return i.NotHost }},
		{"an answer to a socket made before the sensor", Packet{Cookie: 5, Netns: 0, Peer: resolver},
			func(i Ignored) uint64 { return i.NotHost }},
		{"an answer on another socket", Packet{Cookie: 6, Netns: hostNS, Peer: resolver},
			func(i Ignored) uint64 { return i.NoQuery }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := newTracker()
			tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
			tt.ans.Payload = answer(t, 11, "allowed.example.", "192.0.2.66")
			tr.Packet(tt.ans, t0)
			if ns := tr.Names(curl, netip.MustParseAddr("192.0.2.66"), t0); len(ns) != 0 {
				t.Fatalf("names %v", hosts(ns))
			}
			if _, ign := tr.Counts(); tt.why(ign) != 1 {
				t.Fatalf("ignored %+v", ign)
			}
		})
	}
}

// The answer must match the query: its id, its question and the resolver
// it was sent to. A query is answered once, and waits queryLife at most.
func TestTrackerMatchesTheQuery(t *testing.T) {
	second := netip.MustParseAddrPort("192.0.2.53:53")
	ip := netip.MustParseAddr("192.0.2.66")
	tests := []struct {
		name string
		ans  []byte
		peer netip.AddrPort
		at   time.Time
	}{
		{"another id", answer(t, 12, "allowed.example.", ip.String()), resolver, t0},
		{"another question", answer(t, 11, "other.example.", ip.String()), resolver, t0},
		{"another question type", message(t, 11, "allowed.example.", dnsmessage.TypeAAAA, true, dnsmessage.RCodeSuccess,
			rr{"allowed.example.", dnsmessage.TypeA, ip.String(), 5}), resolver, t0},
		{"another configured resolver", answer(t, 11, "allowed.example.", ip.String()), second, t0},
		{"after the query's life", answer(t, 11, "allowed.example.", ip.String()), resolver, t0.Add(queryLife)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewTracker(hostNS)
			tr.SetResolvers([]netip.Addr{resolver.Addr(), second.Addr()})
			tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Peer: resolver, Payload: query(t, 11, "allowed.example.")}, t0)
			tr.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: tt.peer, Payload: tt.ans}, tt.at)
			if ns := tr.Names(curl, ip, t0); len(ns) != 0 {
				t.Fatalf("names %v", hosts(ns))
			}
		})
	}
	tr := newTracker()
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Peer: resolver, Payload: query(t, 11, "a.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: resolver, Payload: answer(t, 11, "a.example.", "192.0.2.1")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: resolver, Payload: answer(t, 11, "a.example.", "192.0.2.2")}, t0)
	if ns := tr.Names(curl, netip.MustParseAddr("192.0.2.2"), t0); len(ns) != 0 {
		t.Fatalf("a second answer to one query gave %v", hosts(ns))
	}
}

// An answer on a socket with no last connect takes the process that sent
// to port 53 on it; with neither, the name is machine-wide only.
func TestTrackerOwnerOfAnUnconnectedSocket(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	tr := newTracker()
	tr.Sent(5, curl, t0)
	tr.Packet(Packet{Out: true, Cookie: 5, Netns: hostNS, Peer: resolver, Payload: query(t, 11, "a.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Netns: hostNS, Peer: resolver, Payload: answer(t, 11, "a.example.", ip.String())}, t0)
	if ns := tr.Names(curl, ip, t0); len(ns) != 1 || !ns[0].Own {
		t.Fatalf("names %v", hosts(ns))
	}
	tr.Packet(Packet{Out: true, Cookie: 6, Netns: hostNS, Peer: resolver, Payload: query(t, 12, "b.example.")}, t0)
	tr.Packet(Packet{Cookie: 6, Netns: hostNS, Peer: resolver, Payload: answer(t, 12, "b.example.", ip.String())}, t0)
	if got := hosts(tr.Names(other, ip, t0)); !slices.Equal(got, []string{"b.example own=false", "a.example own=false"}) {
		t.Fatalf("names %v", got)
	}
}

// Over TCP the message follows its length in the first segment.
func TestTrackerReadsTCP(t *testing.T) {
	frame := func(m []byte) []byte { return append([]byte{byte(len(m) >> 8), byte(len(m))}, m...) }
	tr := newTracker()
	tr.Packet(Packet{Out: true, TCP: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: frame(query(t, 11, "a.example."))}, t0)
	tr.Packet(Packet{TCP: true, Cookie: 5, Netns: hostNS, Owner: curl, Peer: resolver, Payload: frame(answer(t, 11, "a.example.", "192.0.2.1"))}, t0)
	if ns := tr.Names(curl, netip.MustParseAddr("192.0.2.1"), t0); len(ns) != 1 {
		t.Fatalf("names %v", hosts(ns))
	}
}

// No host network namespace known: nothing is evidence.
func TestTrackerWithoutTheHostNamespace(t *testing.T) {
	tr := NewTracker(0)
	tr.SetResolvers([]netip.Addr{resolver.Addr()})
	tr.Packet(Packet{Out: true, Cookie: 5, Peer: resolver, Payload: query(t, 11, "a.example.")}, t0)
	tr.Packet(Packet{Cookie: 5, Peer: resolver, Payload: answer(t, 11, "a.example.", "192.0.2.1")}, t0)
	if ns := tr.Names(curl, netip.MustParseAddr("192.0.2.1"), t0); len(ns) != 0 {
		t.Fatalf("names %v", hosts(ns))
	}
}

// Queries past MaxQueries are not kept, and the ones whose life ended make
// room.
func TestTrackerBoundsTheQueries(t *testing.T) {
	tr := newTracker()
	q := query(t, 1, "a.example.")
	for i := range MaxQueries + 1 {
		tr.Packet(Packet{Out: true, Cookie: uint64(i), Netns: hostNS, UID: uint32(i / QueriesPerAccount), Peer: resolver, Payload: q}, t0)
	}
	if _, ign := tr.Counts(); ign.TooMany != 1 || len(tr.queries) != MaxQueries {
		t.Fatalf("ignored %+v, %d waiting", ign, len(tr.queries))
	}
	tr.Packet(Packet{Out: true, Cookie: 1 << 40, Netns: hostNS, Peer: resolver, Payload: q}, t0.Add(queryLife))
	if len(tr.queries) != 1 {
		t.Fatalf("%d waiting after the others' life ended", len(tr.queries))
	}
}

// The machine-wide map keeps NamesPerAddr names per address, the newest
// first; a name lives its TTL plus an hour, at most a day.
func TestMapsBounds(t *testing.T) {
	m := NewMaps()
	ip := netip.MustParseAddr("192.0.2.1")
	for i := range NamesPerAddr + 2 {
		m.Add(sensor.ProcessKey{}, fmt.Sprintf("n%d.example", i), []Addr{{ip, 60}}, t0.Add(time.Duration(i)*time.Second))
	}
	got := m.Names(curl, ip, t0.Add(time.Minute))
	if len(got) != NamesPerAddr || got[0].Host != "n9.example" || got[NamesPerAddr-1].Host != "n2.example" {
		t.Fatalf("names %v", hosts(got))
	}
	if got := m.Names(curl, ip, t0.Add(time.Hour+time.Minute+10*time.Second)); len(got) != 0 {
		t.Fatalf("names past TTL and an hour: %v", hosts(got))
	}
	m.Add(curl, "long.example", []Addr{{ip, 1 << 31}}, t0)
	if got := m.Names(curl, ip, t0.Add(MaxLife)); len(got) != 0 {
		t.Fatalf("a name kept past a day: %v", hosts(got))
	}
	small := &Maps{addrs: newLRU[netip.Addr, []named](2), own: newLRU[ownKey, named](2)}
	for i := range 3 {
		small.Add(curl, "a.example", []Addr{{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 60}}, t0)
	}
	if small.addrs.len() != 2 || small.own.len() != 2 || len(small.Names(curl, netip.AddrFrom4([4]byte{192, 0, 2, 0}), t0)) != 0 {
		t.Fatal("the maps hold more than their bound, or kept the oldest address")
	}
}

func TestParseResolvConf(t *testing.T) {
	got := ParseResolvConf([]byte("# comment\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\nnameserver bad\noptions edns0\nsearch example\nnameserver ::ffff:192.0.2.1\n"))
	want := []netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.1")}
	if !slices.Equal(got, want) {
		t.Fatalf("resolvers %v, want %v", got, want)
	}
}

// Any packet, as bytes from the network, goes through the tracker without
// a panic, and a name only ever comes from a matched answer.
func FuzzTrackerPacket(f *testing.F) {
	f.Add(query(f, 11, "a.example."), answer(f, 11, "a.example.", "192.0.2.1"), false)
	f.Add([]byte{0, 1}, []byte{0, 0}, true)
	f.Fuzz(func(t *testing.T, q, a []byte, tcp bool) {
		tr := newTracker()
		tr.Packet(Packet{Out: true, TCP: tcp, Cookie: 5, Netns: hostNS, Peer: resolver, Payload: q}, t0)
		tr.Packet(Packet{TCP: tcp, Cookie: 5, Netns: hostNS, Peer: resolver, Payload: a}, t0)
		n, _ := tr.Counts()
		if n > 1 || n == 1 && len(tr.queries) != 0 {
			t.Fatalf("%d names, %d queries waiting", n, len(tr.queries))
		}
	})
}
