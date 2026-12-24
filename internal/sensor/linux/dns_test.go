package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/net/dns/dnsmessage"
)

const hostNS = 4026531840

// rawDNS builds one DNS record as struct dns_event lays it out, from the
// offsets written beside each field in bpf/sensor.c.
func rawDNS(dir uint8, family uint16, addr []byte, cookie, netns uint64, flags uint8, msg []byte) []byte {
	b := make([]byte, dnsRecordSize)
	le := binary.LittleEndian
	le.PutUint64(b[0:], cookie)
	le.PutUint64(b[8:], netns)
	le.PutUint64(b[16:], 12_340_000_000) // owner_start
	le.PutUint32(b[24:], 42)             // owner_tgid
	le.PutUint32(b[28:], uint32(len(msg)))
	copy(b[32:48], addr)
	le.PutUint16(b[48:], 53)
	le.PutUint16(b[50:], family)
	b[52], b[53], b[54] = dir, 17, flags
	le.PutUint32(b[56:], uint32(len(msg))) // wire_len
	copy(b[64:], msg)
	return b
}

func dnsMsg(t *testing.T, id uint16, answer bool, ip string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: answer})
	name := dnsmessage.MustNewName("allowed.example.")
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if answer {
		if err := b.StartAnswers(); err != nil {
			t.Fatal(err)
		}
		if err := b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestDecodeDNS(t *testing.T) {
	msg := []byte("dns message")
	p, err := decodeDNS(rawDNS(dnsIn, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, msg))
	if err != nil {
		t.Fatal(err)
	}
	want := names.Packet{Cookie: 5, Netns: hostNS, Owner: sensor.ProcessKey{PID: 42, Start: 12_340_000_000},
		Peer: netip.MustParseAddrPort("127.0.0.53:53"), Payload: msg}
	if p.Out || p.TCP || p.Cookie != want.Cookie || p.Netns != want.Netns || p.Owner != want.Owner || p.Peer != want.Peer ||
		string(p.Payload) != string(msg) {
		t.Fatalf("packet %+v", p)
	}
	v6 := netip.MustParseAddr("2001:db8::53").As16()
	p, err = decodeDNS(rawDNS(dnsOut, afInet6, v6[:], 5, hostNS, 0, msg))
	if err != nil || !p.Out || p.Netns != 0 || p.Peer.Addr() != netip.MustParseAddr("2001:db8::53") {
		t.Fatalf("packet %+v, %v; want a query with no namespace (the socket was not seen made)", p, err)
	}
	bad := map[string][]byte{
		"short":         make([]byte, 64),
		"family":        rawDNS(dnsIn, 1, nil, 5, hostNS, 0, msg),
		"direction":     rawDNS(3, afInet, nil, 5, hostNS, 0, msg),
		"flags":         rawDNS(dnsIn, afInet, nil, 5, hostNS, 4, msg),
		"empty message": rawDNS(dnsIn, afInet, nil, 5, hostNS, 0, nil),
	}
	long := rawDNS(dnsIn, afInet, nil, 5, hostNS, 0, msg)
	binary.LittleEndian.PutUint32(long[28:], names.MaxMessage+1)
	bad["length past the data"] = long
	for name, raw := range bad {
		if _, err := decodeDNS(raw); err == nil {
			t.Errorf("%s: a record was taken", name)
		}
	}
}

// fakeRing hands out its records, then says the deadline passed.
type fakeRing struct {
	recs     [][]byte
	deadline time.Time
	err      error
}

func (r *fakeRing) ReadInto(rec *ringbuf.Record) error {
	if r.err != nil {
		return r.err
	}
	if len(r.recs) == 0 {
		return os.ErrDeadlineExceeded
	}
	rec.RawSample, r.recs = r.recs[0], r.recs[1:]
	return nil
}

func (r *fakeRing) SetDeadline(t time.Time) { r.deadline = t }

func (r *fakeRing) AvailableBytes() int { return len(r.recs) * dnsRecordSize }

// A connect record takes the names of the DNS records before it: the
// reader drains the DNS ring first. The process that asked gets the name
// as its own; another process gets it as a claim of others.
func TestHandleRecordTakesTheNamesOfTheDNSRing(t *testing.T) {
	ring := &fakeRing{recs: [][]byte{
		rawDNS(dnsOut, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, dnsMsg(t, 11, false, "")),
		rawDNS(dnsIn, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, dnsMsg(t, 11, true, "192.0.2.10")),
	}}
	tr := names.NewTracker(hostNS)
	d := &dnsReader{rd: ring, tracker: tr, resolvers: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.53")} }}
	var sink sliceSink
	recs := &records{host: fakeProcs{}, lineage: sensor.NewLineage(16), sink: &sink,
		procLost: func() (uint64, error) { return 0, nil }, dns: d}
	if err := recs.handle(rawEvent(afInet, 6, []byte{192, 0, 2, 10}, 443), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if len(sink) != 1 || !slices.Equal(sink[0].Names, []sensor.Name{{Host: "allowed.example", Own: true, TTL: 60}}) {
		t.Fatalf("events %+v", sink)
	}
	if !sink[0].NamesWhole {
		t.Fatal("names read with nothing lost are not whole")
	}
	if !ring.deadline.Before(time.Unix(2, 0)) {
		t.Fatalf("the DNS ring was read with deadline %v, which waits", ring.deadline)
	}
	other := rawEvent(afInet, 6, []byte{192, 0, 2, 10}, 443)
	binary.LittleEndian.PutUint32(other[52:], 77) // tgid
	if err := recs.handle(other, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sink[1].Names, []sensor.Name{{Host: "allowed.example", TTL: 60}}) {
		t.Fatalf("another process's names %+v", sink[1].Names)
	}
	// A record the build cannot read ends the sensor, as on the connect ring.
	ring.recs = [][]byte{make([]byte, 10)}
	if err := recs.handle(rawEvent(afInet, 6, []byte{192, 0, 2, 10}, 443), time.Unix(1, 0)); err == nil {
		t.Fatal("a bad DNS record was taken")
	}
	ring.recs, ring.err = [][]byte{nil}, errors.New("bad file descriptor")
	if err := d.drain(time.Unix(1, 0)); err == nil {
		t.Fatal("a failing ring was taken as empty")
	}
}

// growingRing adds a record on each read, as a ring a flood keeps filling.
type growingRing struct {
	fakeRing
	add []byte
}

func (r *growingRing) ReadInto(rec *ringbuf.Record) error {
	err := r.fakeRing.ReadInto(rec)
	if err == nil {
		r.recs = append(r.recs, r.add)
	}
	return err
}

// The reader takes the records that were on the ring when it began, so a
// ring a flood keeps filling cannot hold up the connect records, and it
// reads the resolvers again every resolversEvery.
func TestDNSReaderBounds(t *testing.T) {
	q := rawDNS(dnsOut, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, []byte("x"))
	ring := &growingRing{add: q}
	for range 10 {
		ring.recs = append(ring.recs, q)
	}
	reads := 0
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS), resolvers: func() []netip.Addr { reads++; return nil }}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if len(ring.recs) != 10 {
		t.Fatalf("%d records left, want the 10 that came during the read", len(ring.recs))
	}
	_ = d.drain(t0().Add(resolversEvery - time.Second))
	_ = d.drain(t0().Add(resolversEvery))
	if reads != 2 {
		t.Fatalf("the resolvers were read %d times, want 2", reads)
	}
}

func t0() time.Time { return time.Unix(1_000_000, 0) }

func TestReadResolvers(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "upstream.conf")
	if err := os.WriteFile(a, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("nameserver 192.0.2.53\nnameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readResolvers([]string{a, b, filepath.Join(dir, "missing")})
	want := []netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("192.0.2.53")}
	if !slices.Equal(got, want) {
		t.Fatalf("resolvers %v, want %v", got, want)
	}
}

func TestNamesCheck(t *testing.T) {
	c := namesCheck(nil, []netip.Addr{netip.MustParseAddr("127.0.0.53")}, 3, names.Ignored{NotResolver: 2}, kernelDrops{over: 7})
	if c.Status != sensor.OK || !strings.Contains(c.Message, "127.0.0.53") || !strings.Contains(c.Message, "3 answer(s) gave names") ||
		!strings.Contains(c.Message, "2 not from a resolver") || !strings.Contains(c.Message, "7 records past the budget") {
		t.Fatalf("%+v", c)
	}
	if c := namesCheck(errors.New("zoyyad runs in a network namespace of its own, not the host's"), nil, 0, names.Ignored{}, kernelDrops{}); c.Status != sensor.Fail || c.Fix == "" {
		t.Fatalf("%+v", c)
	}
	if c := namesCheck(nil, nil, 0, names.Ignored{}, kernelDrops{}); c.Status != sensor.Fail || !strings.Contains(c.Message, "names a resolver") {
		t.Fatalf("%+v", c)
	}
	if c := dnsLostCheck(4, nil); c.Status != sensor.Fail || !strings.Contains(c.Message, "4 DNS") {
		t.Fatalf("%+v", c)
	}
	if c := dnsLostCheck(0, nil); c.Status != sensor.OK {
		t.Fatalf("%+v", c)
	}
}

// The DNS programs need cgroup_skb, its two hooks and its six helpers; the
// probe names the first that is missing, and any other probe error counts
// as missing too.
func TestProbeNames(t *testing.T) {
	if err := probeNames(fakeKernel{}); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"CGroupSKB": "the kernel lacks program type cgroup_skb",
		fmt.Sprintf("%v %v", ebpf.CGroupSKB, ebpf.AttachCGroupInetIngress): "the kernel lacks hook cgroup_skb/ingress",
		"CGroupSKB FnRingbufReserve":                                       "the kernel lacks helper bpf_ringbuf_reserve in cgroup_skb",
		"CGroupSKB FnSkbLoadBytes":                                         "the kernel lacks helper bpf_skb_load_bytes in cgroup_skb",
	} {
		err := probeNames(fakeKernel{missing: map[string]error{key: ebpf.ErrNotSupported}})
		if err == nil || err.Error() != want {
			t.Errorf("%s missing: %v, want %q", key, err, want)
		}
	}
	err := probeNames(fakeKernel{missing: map[string]error{"CGroupSKB": errors.New("operation not permitted")}})
	if err == nil || !strings.Contains(err.Error(), "the probe for program type cgroup_skb failed") {
		t.Errorf("a failed probe: %v", err)
	}
	// The sensor's required features do not include them.
	checks, missing := probe(fakeKernel{missing: map[string]error{"CGroupSKB": ebpf.ErrNotSupported}}, "/sys/fs/cgroup")
	if len(missing) != 0 {
		t.Fatalf("missing %v: names are optional", missing)
	}
	for _, c := range checks {
		if strings.Contains(c.Name, "cgroup_skb") {
			t.Errorf("a required check for the DNS programs: %+v", c)
		}
	}
}

// withUID sets the account of a DNS record.
func withUID(raw []byte, uid uint32) []byte {
	binary.LittleEndian.PutUint32(raw[60:], uid)
	return raw
}

// fakeAccounts are the kernel's DNS accounts as a test sets them.
type fakeAccounts struct {
	acc   map[uint32]dnsAccount
	other dnsAccount
	err   error
	lost  uint64
	over  uint64
}

func (f *fakeAccounts) reader(ring ringReader) *dnsReader {
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS),
		lost:     func() (uint64, error) { return f.lost, f.err },
		over:     func() (uint64, error) { return f.over, nil },
		accounts: func() (map[uint32]dnsAccount, dnsAccount, error) { return cloneAccounts(f.acc), f.other, f.err }}
	d.tracker.SetResolvers([]netip.Addr{netip.MustParseAddr("127.0.0.53")})
	return d
}

// A record dropped past an account's budget, or lost on a full ring, marks
// that account alone for names.MaxLife; the other accounts keep whole
// names. A later loss of another reason updates the reason.
func TestDNSReaderMarksTheAccountThatLost(t *testing.T) {
	const alice, bob = 1000, 1001
	f := &fakeAccounts{acc: map[uint32]dnsAccount{alice: {}, bob: {}}}
	d := f.reader(&fakeRing{})
	now := t0()
	step := func(after time.Duration) {
		t.Helper()
		now = now.Add(after)
		if err := d.drain(now); err != nil {
			t.Fatal(err)
		}
	}
	step(0)
	if !d.Whole(alice, nil, now) || !d.Whole(bob, nil, now) {
		t.Fatal("not whole before any loss")
	}
	f.over, f.acc[bob] = 3, dnsAccount{Over: 3}
	step(time.Second)
	if !d.Whole(alice, nil, now) || d.Whole(bob, nil, now) {
		t.Fatalf("after bob's drops: alice %v, bob %v", d.Whole(alice, nil, now), d.Whole(bob, nil, now))
	}
	if c, _ := d.tracker.Losses().Counts(); c[names.WhyOver] != 1 {
		t.Fatalf("counts %v", c)
	}
	f.lost, f.acc[alice] = 1, dnsAccount{Full: 1}
	step(time.Second)
	if d.Whole(alice, nil, now) || d.Whole(bob, nil, now) {
		t.Fatal("after alice's ring loss both should read not whole")
	}
	if c, _ := d.tracker.Losses().Counts(); c[names.WhyOver] != 1 || c[names.WhyFull] != 1 {
		t.Fatalf("counts %v", c)
	}
	step(names.MaxLife - time.Second)
	if d.Whole(alice, nil, now) || !d.Whole(bob, nil, now) {
		t.Fatalf("after bob's window: alice %v, bob %v", d.Whole(alice, nil, now), d.Whole(bob, nil, now))
	}
}

// A loss of the kernel's shared slot marks every account not in its map;
// an account in the map keeps whole names.
func TestDNSReaderOtherAccounts(t *testing.T) {
	const alice, stranger = 1000, 4242
	f := &fakeAccounts{acc: map[uint32]dnsAccount{alice: {}}}
	d := f.reader(&fakeRing{})
	f.over, f.other = 1, dnsAccount{Over: 1}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if !d.Whole(alice, nil, t0()) || d.Whole(stranger, nil, t0()) {
		t.Fatal("the shared slot's loss marked the wrong accounts")
	}
}

// When a count or the accounts cannot be read, every account that had a
// DNS record in this read or the one before is marked, and no other.
func TestDNSReaderUnreadMarksTheAccountsWithTraffic(t *testing.T) {
	const alice, bob, carol = 1000, 1001, 1002
	res := []byte{127, 0, 0, 53}
	f := &fakeAccounts{acc: map[uint32]dnsAccount{}}
	ring := &fakeRing{recs: [][]byte{withUID(rawDNS(dnsOut, afInet, res, 5, hostNS, dnsCreated, dnsMsg(t, 1, false, "")), alice)}}
	d := f.reader(ring)
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	ring.recs = [][]byte{withUID(rawDNS(dnsOut, afInet, res, 6, hostNS, dnsCreated, dnsMsg(t, 2, false, "")), bob)}
	f.err = errors.New("map gone")
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if d.Whole(alice, nil, t0()) || d.Whole(bob, nil, t0()) || !d.Whole(carol, nil, t0()) {
		t.Fatalf("alice %v, bob %v, carol %v", d.Whole(alice, nil, t0()), d.Whole(bob, nil, t0()), d.Whole(carol, nil, t0()))
	}
	if c, _ := d.tracker.Losses().Counts(); c[names.WhyUnread] != 2 {
		t.Fatalf("counts %v", c)
	}
}

// The account of a DNS record is decoded.
func TestDecodeDNSAccount(t *testing.T) {
	p, err := decodeDNS(withUID(rawDNS(dnsOut, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, dnsMsg(t, 1, false, "")), 4242))
	if err != nil || p.UID != 4242 {
		t.Fatalf("%+v, %v", p, err)
	}
}

// The resolvers go to the kernel with the filter off while they are
// written, and the filter turns on only when every resolver fits.
func TestKernelResolvers(t *testing.T) {
	res, filter := fakeMap{}, fakeMap{}
	set := kernelResolvers(res, filter)
	a, b := netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("2001:db8::53")
	if err := set([]netip.Addr{a, b}); err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[resolverKey(b)] != uint8(1) || filter[uint32(0)] != uint32(1) {
		t.Fatalf("resolvers %v, filter %v", res, filter)
	}
	if k := resolverKey(netip.MustParseAddr("::ffff:127.0.0.53")); k.Family != afInet || k.Addr[0] != 127 || k.Addr[4] != 0 {
		t.Fatalf("a mapped address: %+v", k)
	}
	if err := set([]netip.Addr{b}); err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || filter[uint32(0)] != uint32(1) {
		t.Fatalf("after a change: resolvers %v, filter %v", res, filter)
	}
	many := make([]netip.Addr, maxKernelResolvers+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
	}
	if err := set(many); err != nil {
		t.Fatal(err)
	}
	if len(res) != 0 || filter[uint32(0)] != uint32(0) {
		t.Fatalf("too many: resolvers %d, filter %v", len(res), filter)
	}
	if err := set(nil); err != nil || filter[uint32(0)] != uint32(0) {
		t.Fatalf("none: filter %v, %v", filter, err)
	}
}

type fakeMap map[any]any

func (m fakeMap) Put(k, v any) error { m[k] = v; return nil }
func (m fakeMap) Delete(k any) error { delete(m, k); return nil }

func TestCompleteCheck(t *testing.T) {
	if c := completeCheck([names.NumWhy]int{}, false); c.Status != sensor.OK || c.Name != sensor.NamesCompleteCheck {
		t.Fatalf("%+v", c)
	}
	var by [names.NumWhy]int
	by[names.WhyOver], by[names.WhyFull] = 2, 1
	c := completeCheck(by, true)
	for _, part := range []string{"2 account(s): " + names.WhyOver.Text(), "1 account(s): " + names.WhyFull.Text(), "every account past the first 4096"} {
		if c.Status != sensor.Fail || !strings.Contains(c.Message, part) {
			t.Errorf("%q lacks %q", c.Message, part)
		}
	}
}

// After a loss of the connect's account, its connects read "name
// unknown", not "no name", for names.MaxLife; another account's connects
// keep whole names.
func TestHandleRecordAfterALossNamesUnknown(t *testing.T) {
	f := &fakeAccounts{acc: map[uint32]dnsAccount{1000: {}}}
	d := f.reader(&fakeRing{})
	var sink sliceSink
	recs := &records{host: fakeProcs{}, lineage: sensor.NewLineage(16), sink: &sink,
		procLost: func() (uint64, error) { return 0, nil }, dns: d}
	connect := func(uid uint32, at time.Time) sensor.Event {
		t.Helper()
		raw := rawEvent(afInet, 6, []byte{192, 0, 2, 10}, 443)
		binary.LittleEndian.PutUint32(raw[60:], uid)
		if err := recs.handle(raw, at); err != nil {
			t.Fatal(err)
		}
		return sink[len(sink)-1]
	}
	if ev := connect(1000, t0()); !ev.NamesWhole {
		t.Fatal("whole before any loss")
	}
	f.lost, f.acc[1000] = 1, dnsAccount{Full: 1} // its answer found no room on the ring
	if ev := connect(1000, t0().Add(time.Second)); ev.NamesWhole || len(ev.Names) != 0 {
		t.Fatalf("connect at the loss %+v", ev)
	}
	if ev := connect(1000, t0().Add(time.Hour)); ev.NamesWhole {
		t.Fatal("a later connect of the account read no name")
	}
	if ev := connect(1001, t0().Add(time.Hour)); !ev.NamesWhole {
		t.Fatal("another account lost its whole names")
	}
}

func cloneAccounts(m map[uint32]dnsAccount) map[uint32]dnsAccount {
	out := make(map[uint32]dnsAccount, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// lookupOwner finds uid in prefixes as the kernel's trie does: the longest
// prefix that holds it.
func lookupOwner(prefixes map[dnsOwnerKey]uint32, uid uint32) (uint32, bool) {
	best, owner, ok := -1, uint32(0), false
	for k, v := range prefixes {
		start := binary.BigEndian.Uint32(k.UID[:])
		mask := uint32(0)
		if k.PrefixLen > 0 {
			mask = ^uint32(0) << (32 - k.PrefixLen)
		}
		if uid&mask == start && int(k.PrefixLen) > best {
			best, owner, ok = int(k.PrefixLen), v, true
		}
	}
	return owner, ok
}

// The prefixes of a subuid range cover every uid of the range and no uid
// next to it, for ranges that are and are not aligned, and a range with no
// owner in /etc/passwd counts as its first uid.
func TestOwnerPrefixesCoverTheRanges(t *testing.T) {
	ranges := []account.Range{
		{Owner: 1000, Start: 100000, Count: 65536},
		{Owner: 1001, Start: 165536, Count: 65536},
		{Owner: account.RangeBit | 231072, Start: 231072, Count: 10},
		{Owner: 1002, Start: 1 << 20, Count: 1 << 16},
	}
	prefixes, ok := ownerPrefixes(ranges, maxOwnerPrefixes)
	if !ok {
		t.Fatal("the ranges do not fit")
	}
	for _, tc := range []struct {
		uid   uint32
		owner uint32
		in    bool
	}{
		{99999, 0, false}, {100000, 1000, true}, {131071, 1000, true}, {165535, 1000, true},
		{165536, 1001, true}, {231071, 1001, true}, {231072, 231072, true}, {231081, 231072, true},
		{231082, 0, false}, {1<<20 - 1, 0, false}, {1 << 20, 1002, true}, {1<<20 + 1<<16 - 1, 1002, true},
		{1<<20 + 1<<16, 0, false}, {1000, 0, false},
	} {
		owner, in := lookupOwner(prefixes, tc.uid)
		if in != tc.in || owner != tc.owner {
			t.Errorf("uid %d: owner %d, %v; want %d, %v", tc.uid, owner, in, tc.owner, tc.in)
		}
	}
	if len(prefixes) > 64 {
		t.Errorf("%d prefixes for four ranges", len(prefixes))
	}
	if _, ok := ownerPrefixes(ranges, 3); ok {
		t.Error("ranges past the bound were taken")
	}
}

// writeOwners replaces the prefixes it wrote before.
func TestWriteOwners(t *testing.T) {
	m := fakeMap{}
	write := writeOwners(m)
	if _, err := write([]account.Range{{Owner: 1000, Start: 100000, Count: 65536}}); err != nil {
		t.Fatal(err)
	}
	first := len(m)
	if _, err := write([]account.Range{{Owner: 1001, Start: 1 << 20, Count: 1 << 16}}); err != nil {
		t.Fatal(err)
	}
	if first == 0 || len(m) != 1 {
		t.Fatalf("%d prefixes, then %d; want some, then 1", first, len(m))
	}
}

// One person's subordinate uids share one account: a loss of any of them
// marks the person, so its own connects and those of its other subordinate
// uids are not whole, and another person's are.
func TestDNSReaderChargesTheOwnerOfASubordinateUID(t *testing.T) {
	const ann, ben = 1000, 1001
	f := &fakeAccounts{acc: map[uint32]dnsAccount{ann: {}, ben: {}}}
	d := f.reader(&fakeRing{})
	d.setRanges([]account.Range{{Owner: ann, Start: 100000, Count: 65536}})
	f.over, f.acc[ann] = 5, dnsAccount{Over: 5} // the kernel charged ann for uid 100042
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	for uid, want := range map[uint32]bool{ann: false, 100042: false, 165535: false, ben: true, 165536: true} {
		if got := d.Whole(uid, nil, t0()); got != want {
			t.Errorf("uid %d: whole %v, want %v", uid, got, want)
		}
	}
}

// While a local resolver's account is marked, a connect with no name of
// its own is not whole: its names came through that resolver. A connect
// whose own answer gave its name stays whole, and so does every connect
// once the resolver's mark ends.
func TestDNSReaderResolverLossFailsClosedForBorrowedNames(t *testing.T) {
	const resolved, alice = 990, 1000
	f := &fakeAccounts{acc: map[uint32]dnsAccount{resolved: {}, alice: {}}}
	d := f.reader(&fakeRing{})
	d.setRelays([]uint32{resolved})
	borrowed := []sensor.Name{{Host: "denied.example", TTL: 60}}
	own := []sensor.Name{{Host: "allowed.example", Own: true, TTL: 60}}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if !d.Whole(alice, borrowed, t0()) || !d.Whole(alice, nil, t0()) {
		t.Fatal("not whole before any loss")
	}
	f.over, f.acc[resolved] = 9, dnsAccount{Over: 9}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if d.Whole(alice, borrowed, t0()) || d.Whole(alice, nil, t0()) {
		t.Fatal("a connect with names from the marked resolver reads whole")
	}
	if !d.Whole(alice, own, t0()) {
		t.Fatal("a connect with its own name lost it to the resolver's mark")
	}
	if !d.Whole(alice, borrowed, t0().Add(names.RelayTail)) {
		t.Fatal("the resolver's mark outlived RelayTail")
	}
}

// A resolver's mark holds while its losses go on and ends RelayTail after
// the last one; doctor names it as the resolver over budget. An ordinary
// account's mark still lasts names.MaxLife.
func TestDNSReaderResolverMarkIsShortAndRenews(t *testing.T) {
	const resolved, alice, bob = 990, 1000, 1001
	f := &fakeAccounts{acc: map[uint32]dnsAccount{resolved: {}, alice: {}, bob: {}}}
	d := f.reader(&fakeRing{})
	d.setRelays([]uint32{resolved})
	now := t0()
	lose := func(uid uint32, after time.Duration) {
		t.Helper()
		now = now.Add(after)
		a := f.acc[uid]
		a.Over++
		f.acc[uid], f.over = a, f.over+1
		if err := d.drain(now); err != nil {
			t.Fatal(err)
		}
	}
	lose(resolved, 0)
	lose(bob, 0)
	if c, _ := d.tracker.Losses().Counts(); c[names.WhyRelay] != 1 || c[names.WhyOver] != 1 {
		t.Fatalf("counts %v", c)
	}
	for range 10 { // a flood that goes on for 40 minutes
		lose(resolved, 4*time.Minute)
	}
	if d.Whole(alice, nil, now.Add(names.RelayTail-time.Second)) {
		t.Fatal("the resolver's mark ended while its losses went on")
	}
	if !d.Whole(alice, nil, now.Add(names.RelayTail)) {
		t.Fatal("the resolver's mark outlived its tail")
	}
	if d.Whole(bob, nil, now.Add(names.RelayTail)) {
		t.Fatal("bob's ordinary mark ended with the resolver's")
	}
	if c := completeCheck(d.tracker.Losses().Counts()); !strings.Contains(c.Message, "1 account(s): resolver over budget") {
		t.Fatalf("doctor: %q", c.Message)
	}
}

// The relays are the resolvers' accounts that exist here, nscd among them;
// root is in the larger budget but is no relay.
func TestDNSAccountsFindTheRelays(t *testing.T) {
	logins := map[string]uint32{"systemd-resolve": 990, "nscd": 28, "root": 0, "dnsmasq": 0}
	big, relays := dnsAccounts(func(name string) (uint32, bool) { uid, ok := logins[name]; return uid, ok })
	if !slices.Equal(big, []uint32{0, 990, 28}) || !slices.Equal(relays, []uint32{990, 28}) {
		t.Fatalf("big %v, relays %v", big, relays)
	}
}

// When the ranges need more prefixes than the map holds, every uid of
// their span counts as one account (fail closed), never each as its own;
// a uid outside the span keeps its own account; the reader counts the same
// way as the prefixes it wrote.
func TestRangesPastTheMapShareOneAccount(t *testing.T) {
	ranges := []account.Range{{Owner: 1000, Start: 100001, Count: 3}, {Owner: 1001, Start: 200003, Count: 5}}
	o, prefixes := countAs(ranges, 3)
	if !o.overflow || len(prefixes) > 64 {
		t.Fatalf("overflow %v, %d prefixes", o.overflow, len(prefixes))
	}
	for uid, want := range map[uint32]uint32{100001: rangesOverflow, 150000: rangesOverflow, 200007: rangesOverflow,
		100000: 100000, 200008: 200008, 1000: 1000} {
		got, in := lookupOwner(prefixes, uid)
		if !in {
			got = uid
		}
		if got != want || o.of(uid) != want {
			t.Errorf("uid %d: kernel %d, reader %d; want %d", uid, got, o.of(uid), want)
		}
	}
	f := &fakeAccounts{acc: map[uint32]dnsAccount{rangesOverflow: {}}}
	d := f.reader(&fakeRing{})
	m := fakeMap{}
	d.setOwners = func(r []account.Range) (owners, error) {
		o, p := countAs(r, 3)
		for k, v := range p {
			m[k] = v
		}
		return o, nil
	}
	d.setRanges(ranges)
	f.over, f.acc[rangesOverflow] = 1, dnsAccount{Over: 1}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if d.Whole(100002, nil, t0()) || d.Whole(200004, nil, t0()) || !d.Whole(1000, nil, t0()) {
		t.Fatal("the shared overflow account is not marked for its uids alone")
	}
}
