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
		"flags":         rawDNS(dnsIn, afInet, nil, 5, hostNS, 2, msg),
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

// The reader stops after dnsBatch records, so a flood of DNS records
// cannot hold up the connect records, and reads the resolvers again
// every resolversEvery.
func TestDNSReaderBounds(t *testing.T) {
	ring := &fakeRing{}
	for range dnsBatch + 10 {
		ring.recs = append(ring.recs, rawDNS(dnsOut, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, []byte("x")))
	}
	reads := 0
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS), resolvers: func() []netip.Addr { reads++; return nil }}
	if err := d.drain(t0()); err != nil {
		t.Fatal(err)
	}
	if len(ring.recs) != 10 {
		t.Fatalf("%d records left, want 10", len(ring.recs))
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
	c := namesCheck(nil, []netip.Addr{netip.MustParseAddr("127.0.0.53")}, 3, names.Ignored{NotResolver: 2})
	if c.Status != sensor.OK || !strings.Contains(c.Message, "127.0.0.53") || !strings.Contains(c.Message, "3 answer(s) gave names") ||
		!strings.Contains(c.Message, "2 not from a resolver") {
		t.Fatalf("%+v", c)
	}
	if c := namesCheck(errors.New("zoyyad runs in a network namespace of its own, not the host's"), nil, 0, names.Ignored{}); c.Status != sensor.Fail || c.Fix == "" {
		t.Fatalf("%+v", c)
	}
	if c := namesCheck(nil, nil, 0, names.Ignored{}); c.Status != sensor.Fail || !strings.Contains(c.Message, "names a resolver") {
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

// The names count as whole only when no read let a record go within
// names.MaxLife: a record lost on the ring, a count that cannot be read, a
// read cut at dnsBatch, or a query turned away each keep every later
// connect "name unknown" for that long, the same address included.
func TestDNSReaderWhole(t *testing.T) {
	query := func(id uint16) []byte {
		return rawDNS(dnsOut, afInet, []byte{127, 0, 0, 53}, 5, hostNS, dnsCreated, dnsMsg(t, id, false, ""))
	}
	var lost uint64
	var lostErr error
	ring := &fakeRing{}
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS), lost: func() (uint64, error) { return lost, lostErr }}
	d.tracker.SetResolvers([]netip.Addr{netip.MustParseAddr("127.0.0.53")})
	now := t0()
	step := func(name string, after time.Duration, want bool) {
		t.Helper()
		now = now.Add(after)
		if err := d.drain(now); err != nil {
			t.Fatal(err)
		}
		if got := d.Whole(now); got != want {
			t.Fatalf("%s: Whole = %v, want %v", name, got, want)
		}
	}
	step("nothing happened", 0, true)
	lost = 3
	step("records lost", time.Second, false)
	step("a later connect", time.Minute, false)
	step("just before the window ends", names.MaxLife-time.Minute-time.Nanosecond, false)
	step("the window ended", time.Nanosecond, true)
	lostErr = errors.New("map gone")
	step("the count cannot be read", time.Second, false)
	lostErr = nil
	step("the count reads again, still in the window", time.Second, false)
	step("past the window", names.MaxLife, true)
	for i := range dnsBatch + 1 {
		ring.recs = append(ring.recs, query(uint16(i)))
	}
	step("a read cut at its limit", time.Second, false)
	step("the rest, past the window", names.MaxLife, true)
	// A table of waiting queries filled past MaxQueries turns one away.
	for i := range names.MaxQueries {
		ring.recs = append(ring.recs, query(uint16(20000+i)))
	}
	step("a query turned away", time.Second, false)
}

// After a loss, a later connect to the address whose answer was lost gets
// "name unknown", not "no name".
func TestHandleRecordAfterALossNamesUnknown(t *testing.T) {
	var lost uint64
	ring := &fakeRing{}
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS), lost: func() (uint64, error) { return lost, nil }}
	d.tracker.SetResolvers([]netip.Addr{netip.MustParseAddr("127.0.0.53")})
	var sink sliceSink
	recs := &records{host: fakeProcs{}, lineage: sensor.NewLineage(16), sink: &sink,
		procLost: func() (uint64, error) { return 0, nil }, dns: d}
	connect := func(at time.Time) sensor.Event {
		t.Helper()
		if err := recs.handle(rawEvent(afInet, 6, []byte{192, 0, 2, 10}, 443), at); err != nil {
			t.Fatal(err)
		}
		return sink[len(sink)-1]
	}
	if ev := connect(t0()); !ev.NamesWhole {
		t.Fatal("whole before any loss")
	}
	lost = 1 // the answer for 192.0.2.10 found no room on the ring
	if ev := connect(t0().Add(time.Second)); ev.NamesWhole || len(ev.Names) != 0 {
		t.Fatalf("connect at the loss %+v", ev)
	}
	if ev := connect(t0().Add(time.Hour)); ev.NamesWhole {
		t.Fatal("a later connect to the same address read no name")
	}
}
