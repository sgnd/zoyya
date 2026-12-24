package names

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bounds of the queries that wait for their answer.
const (
	// MaxQueries is how many queries wait at once. A query past it is not
	// kept, so its answer gives no name.
	MaxQueries = 4096
	// QueriesPerSender is how many of them one process, or one socket with
	// no last connect, may hold, so one program cannot take every place.
	QueriesPerSender = 256
	// queryLife is how long a query waits for its answer.
	queryLife = 10 * time.Second
	// MaxSenders is how many sockets the tracker keeps the sender of, for
	// an answer whose socket has no last connect.
	MaxSenders = 4096
)

// dnsPort is the port of the resolvers the machine is configured to use.
const dnsPort = 53

// Packet is one DNS packet the sensor saw on a socket.
type Packet struct {
	// Out: a query going out. Otherwise an answer coming in.
	Out    bool
	Cookie uint64 // the socket's
	// Netns is the cookie of the socket's network namespace, as the kernel
	// recorded it when the socket was made; 0 when the sensor did not see
	// the socket made.
	Netns uint64
	// Owner is the process of the last connect on the socket; the zero key
	// when the socket has none.
	Owner sensor.ProcessKey
	// Peer is the resolver: where a query goes, where an answer comes from.
	Peer netip.AddrPort
	// TCP: the payload is the first segment of a TCP stream, with the
	// message's length first.
	TCP     bool
	Payload []byte
	// Cut: the message was longer than the record holds.
	Cut bool
	// Turned: an answer to a sender the kernel dropped a query of shortly
	// before, so it may answer the dropped query.
	Turned bool
}

// senderKey names who holds a waiting query: a process, or for a socket
// with no last connect, the socket.
type senderKey struct {
	proc   sensor.ProcessKey
	cookie uint64
}

func senderOf(p Packet) senderKey {
	if p.Owner != (sensor.ProcessKey{}) {
		return senderKey{proc: p.Owner}
	}
	return senderKey{cookie: p.Cookie}
}

type queryKey struct {
	cookie uint64
	id     uint16
}

type waiting struct {
	q     Query
	peer  netip.AddrPort
	owner sensor.ProcessKey
	from  senderKey
	until time.Time
}

type sender struct {
	proc  sensor.ProcessKey
	until time.Time
}

// Ignored counts the DNS packets that gave no name, by why.
type Ignored struct {
	NotHost     uint64 `json:"not_host"`     // the socket is not of the host network namespace, or was made before the sensor
	NotResolver uint64 `json:"not_resolver"` // the answer did not come from a configured resolver
	NoQuery     uint64 `json:"no_query"`     // no query on that socket waits for this answer
	Unreadable  uint64 `json:"unreadable"`   // not a DNS message the sensor reads
	TooMany     uint64 `json:"too_many"`     // a query found MaxQueries waiting already, or QueriesPerSender of its sender
}

// Tracker turns DNS packets into names. An answer is evidence only when
// its socket lives in the host network namespace, it comes from a resolver
// the machine is configured to use, and it matches a query that went out
// on the same socket to that resolver, with the same id and question. Not
// safe for use by several goroutines at once, except Counts.
type Tracker struct {
	host      uint64                       // the cookie of the host network namespace; 0: not known, so no evidence
	resolvers atomic.Pointer[[]netip.Addr] // read by doctor from another goroutine
	queries   map[queryKey]waiting
	senders   *lru[uint64, sender]
	maps      *Maps
	held      map[senderKey]int // waiting queries by sender
	// turned are the senders the tracker turned a query of away, until
	// queryLife after: an answer to one that matches no query may be the
	// answer of that query, so its addresses go to lost.
	turned *lru[senderKey, time.Time]
	lost   *losses
	// For doctor: the addresses and senders that may lack names, as of the
	// last Prune, and the last machine-wide gap (NoteGap).
	lostN, saturatedN atomic.Int64
	gap               atomic.Int64 // unix ns; 0: none
	gapWhy            atomic.Pointer[string]
	// The counts, read by doctor from another goroutine.
	notHost, notResolver, noQuery, unreadable, tooMany atomic.Uint64
	names                                              atomic.Uint64 // answers that gave names
}

// NewTracker makes a tracker for the network namespace with cookie host,
// with no resolver yet.
func NewTracker(host uint64) *Tracker {
	return &Tracker{host: host, queries: make(map[queryKey]waiting), senders: newLRU[uint64, sender](MaxSenders), maps: NewMaps(),
		held: make(map[senderKey]int), turned: newLRU[senderKey, time.Time](MaxSenders), lost: newLosses()}
}

// SetResolvers sets the addresses of the resolvers the machine uses.
func (t *Tracker) SetResolvers(addrs []netip.Addr) {
	list := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		list = append(list, a.Unmap())
	}
	t.resolvers.Store(&list)
}

// Resolvers returns a copy of the resolvers set. It may be called from any
// goroutine.
func (t *Tracker) Resolvers() []netip.Addr {
	if p := t.resolvers.Load(); p != nil {
		return slices.Clone(*p)
	}
	return nil
}

// Sent notes that proc connected or sent with an address to port 53 on
// the socket with cookie, for an answer on a socket with no last connect.
func (t *Tracker) Sent(cookie uint64, proc sensor.ProcessKey, now time.Time) {
	t.senders.put(cookie, sender{proc, now.Add(queryLife)})
}

// Packet takes one DNS packet seen at now.
func (t *Tracker) Packet(p Packet, now time.Time) {
	if t.host == 0 || p.Netns != t.host {
		t.notHost.Add(1)
		return
	}
	msg := p.Payload
	if p.TCP {
		var err error
		if msg, err = Unframe(msg); err != nil {
			t.unreadable.Add(1)
			return
		}
	}
	peer := netip.AddrPortFrom(p.Peer.Addr().Unmap(), p.Peer.Port())
	if p.Out {
		t.query(p, peer, msg, now)
		return
	}
	if peer.Port() != dnsPort || !slices.Contains(t.Resolvers(), peer.Addr()) {
		t.notResolver.Add(1)
		return
	}
	a, err := ParseAnswer(msg)
	if err != nil {
		t.unreadable.Add(1)
		return
	}
	k := queryKey{p.Cookie, a.ID}
	w, ok := t.queries[k]
	if !ok || !w.until.After(now) || w.peer != peer || w.q != a.Query {
		t.noQuery.Add(1)
		t.unmatched(p, a, now)
		return
	}
	t.drop(k, w)
	owner := p.Owner
	if owner == (sensor.ProcessKey{}) {
		owner = w.owner
	}
	if s, ok := t.senders.get(p.Cookie); owner == (sensor.ProcessKey{}) && ok && s.until.After(now) {
		owner = s.proc
	}
	if len(a.Addrs) > 0 {
		t.names.Add(1)
		t.maps.Add(owner, a.Name, a.Addrs, now)
		if !p.Cut {
			t.answered(a)
		}
	}
}

// unmatched takes an answer that matched no query. When its sender had a
// query turned away within queryLife (by the kernel: p.Turned), its
// addresses may lack its name, as a loss of that sender.
func (t *Tracker) unmatched(p Packet, a Answer, now time.Time) {
	from := senderOf(p)
	at, ok := t.turned.get(from)
	if len(a.Addrs) == 0 || !p.Turned && (!ok || now.Sub(at) >= queryLife) {
		return
	}
	for _, x := range a.Addrs {
		if !t.lost.add(x.IP.Unmap(), a.Name, from, now) {
			t.NoteGap(now, GapManySenders)
			break
		}
	}
	t.count()
}

// answered notes a whole answer: the addresses it gives no longer lack
// its name.
func (t *Tracker) answered(a Answer) {
	for _, x := range a.Addrs {
		t.lost.clear(x.IP.Unmap(), a.Name)
	}
	t.count()
}

func (t *Tracker) count() {
	t.lostN.Store(int64(len(t.lost.m)))
	t.saturatedN.Store(int64(len(t.lost.saturated)))
}

// Prune drops the losses that ended by now, so the counts doctor reads
// hold only live ones.
func (t *Tracker) Prune(now time.Time) {
	t.lost.prune(now)
	t.count()
}

// Lost tells whether a connect of proc on the socket with cookie to ip
// may lack a name at now: ip lacks one, or every address of that sender
// does.
func (t *Tracker) Lost(proc sensor.ProcessKey, cookie uint64, ip netip.Addr, now time.Time) bool {
	return t.lost.has(ip.Unmap(), now) || t.lost.hasSender(senderKey{proc: proc}, now) ||
		t.lost.hasSender(senderKey{cookie: cookie}, now)
}

// LostCounts are the addresses, and the senders, that may lack names. It
// may be called from any goroutine.
func (t *Tracker) LostCounts() (addrs, senders int) {
	return int(t.lostN.Load()), int(t.saturatedN.Load())
}

// The reasons of a machine-wide gap.
const (
	GapRing        = "a DNS record was lost on the ring or a read was cut"
	GapManySenders = "more than 1024 programs lost DNS answers at once"
)

// NoteGap notes that at at any address may lack a name, for why. The zero
// time forgets it.
func (t *Tracker) NoteGap(at time.Time, why string) {
	if at.IsZero() {
		t.gap.Store(0)
		return
	}
	t.gapWhy.Store(&why)
	t.gap.Store(at.UnixNano())
}

// GapAt is the time of the last machine-wide gap and why; the zero time:
// none. It may be called from any goroutine.
func (t *Tracker) GapAt() (time.Time, string) {
	n := t.gap.Load()
	if n == 0 {
		return time.Time{}, ""
	}
	why := GapRing
	if p := t.gapWhy.Load(); p != nil {
		why = *p
	}
	return time.Unix(0, n), why
}

// drop removes the waiting query k.
func (t *Tracker) drop(k queryKey, w waiting) {
	delete(t.queries, k)
	if t.held[w.from]--; t.held[w.from] <= 0 {
		delete(t.held, w.from)
	}
}

func (t *Tracker) query(p Packet, peer netip.AddrPort, msg []byte, now time.Time) {
	q, err := ParseQuery(msg)
	if err != nil {
		t.unreadable.Add(1)
		return
	}
	from := senderOf(p)
	if len(t.queries) >= MaxQueries || t.held[from] >= QueriesPerSender {
		for k, w := range t.queries {
			if !w.until.After(now) {
				t.drop(k, w)
			}
		}
		if len(t.queries) >= MaxQueries || t.held[from] >= QueriesPerSender {
			t.tooMany.Add(1)
			t.turned.put(from, now)
			return
		}
	}
	k := queryKey{p.Cookie, q.ID}
	if old, ok := t.queries[k]; ok {
		t.drop(k, old)
	}
	t.queries[k] = waiting{q: q, peer: peer, owner: p.Owner, from: from, until: now.Add(queryLife)}
	t.held[from]++
}

// Names are the names DNS answers gave for ip, for an event of proc at now
// (Maps.Names).
func (t *Tracker) Names(proc sensor.ProcessKey, ip netip.Addr, now time.Time) []sensor.Name {
	return t.maps.Names(proc, ip, now)
}

// Counts are the answers that gave names, and the packets that gave none.
// It may be called from any goroutine.
func (t *Tracker) Counts() (names uint64, ignored Ignored) {
	return t.names.Load(), Ignored{NotHost: t.notHost.Load(), NotResolver: t.notResolver.Load(),
		NoQuery: t.noQuery.Load(), Unreadable: t.unreadable.Load(), TooMany: t.tooMany.Load()}
}
