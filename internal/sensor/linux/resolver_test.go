package linux

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
)

// rawResolver builds one record of a send to or from the local resolver
// as struct resolver_event lays it out, from the offsets written beside
// each field in bpf/sensor.c.
func rawResolver(dir uint8, stream uint64, uid uint32, wire int, data string) []byte {
	b := make([]byte, resolverRecordSize)
	le := binary.LittleEndian
	le.PutUint64(b[0:], stream)
	if dir == resolverRequest {
		le.PutUint64(b[8:], 12_340_000_000) // client_start
		le.PutUint32(b[16:], 42)            // client_tgid
	}
	le.PutUint32(b[20:], uid)
	le.PutUint32(b[24:], uint32(len(data)))
	le.PutUint32(b[28:], uint32(wire))
	b[32] = dir
	copy(b[40:], data)
	return b
}

const (
	varlinkRequest = `{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"denied.example"}}` + "\x00"
	varlinkReply   = `{"parameters":{"addresses":[{"ifindex":2,"family":2,"address":[192,0,2,10]}],"name":"denied.example"}}` + "\x00"
)

func TestDecodeResolver(t *testing.T) {
	v, err := decodeResolver(rawResolver(resolverRequest, 7, 1000, len(varlinkRequest), varlinkRequest))
	if err != nil {
		t.Fatal(err)
	}
	want := names.Varlink{Request: true, Stream: 7, Client: sensor.ProcessKey{PID: 42, Start: 12_340_000_000}, UID: 1000}
	if string(v.Data) != varlinkRequest || v.Cut {
		t.Fatalf("data %q, cut %v", v.Data, v.Cut)
	}
	if !v.Request || v.Stream != want.Stream || v.Client != want.Client || v.UID != want.UID {
		t.Fatalf("request %+v", v)
	}
	v, err = decodeResolver(rawResolver(resolverReply, 7, 1000, len(varlinkReply)+5000, varlinkReply))
	if err != nil || v.Request || !v.Cut || v.Client != (sensor.ProcessKey{}) {
		t.Fatalf("reply %+v, %v", v, err)
	}
	for name, raw := range map[string][]byte{
		"short":     make([]byte, 10),
		"direction": rawResolver(3, 7, 1000, 1, "x"),
		"empty":     rawResolver(resolverReply, 7, 1000, 0, ""),
		"too long": func() []byte {
			b := rawResolver(resolverReply, 7, 1000, 1, "x")
			binary.LittleEndian.PutUint32(b[24:], resolverData+1)
			return b
		}(),
		"wire": rawResolver(resolverReply, 7, 1000, 0, "x"),
	} {
		if _, err := decodeResolver(raw); err == nil {
			t.Errorf("%s: a bad record was taken", name)
		}
	}
}

// The DNS reader takes the resolver's records from the DNS ring: a
// program that asked systemd-resolved gets the name as its own, and a
// reply that was cut marks the program's account, not the resolver's.
func TestDNSReaderTakesResolverRecords(t *testing.T) {
	ring := &fakeRing{recs: [][]byte{
		rawResolver(resolverRequest, 7, 1000, len(varlinkRequest), varlinkRequest),
		rawResolver(resolverReply, 7, 1000, len(varlinkReply), varlinkReply),
		rawResolver(resolverRequest, 8, 1001, len(varlinkRequest), varlinkRequest),
		rawResolver(resolverReply, 8, 1001, 5000, varlinkReply),
	}}
	tr := names.NewTracker(hostNS)
	d := &dnsReader{rd: ring, tracker: tr}
	now := time.Unix(1, 0)
	if err := d.drain(now); err != nil {
		t.Fatal(err)
	}
	proc := sensor.ProcessKey{PID: 42, Start: 12_340_000_000}
	if got := tr.Names(proc, netip.MustParseAddr("192.0.2.10"), now); !slices.Equal(got, []sensor.Name{{Host: "denied.example", Own: true}}) {
		t.Fatalf("names %+v", got)
	}
	if !d.Whole(1000, now) || d.Whole(1001, now) {
		t.Fatalf("whole: account 1000 %v, 1001 %v", d.Whole(1000, now), d.Whole(1001, now))
	}
}

func TestResolverCheck(t *testing.T) {
	ok := resolverCheck(nil)
	off := resolverCheck(errors.New("no BTF"))
	if ok.Status != sensor.OK || off.Status == sensor.OK || !strings.Contains(off.Message, "no BTF") {
		t.Fatalf("checks %+v %+v", ok, off)
	}
	for _, c := range []sensor.Check{ok, off} {
		if !strings.Contains(c.Message, "D-Bus (org.freedesktop.resolve1)") {
			t.Errorf("%q does not name the untraced D-Bus lookups", c.Message)
		}
	}
}

// A request whose reply never reaches the ring marks the asking account
// once it expires, at the next read of the ring.
func TestDNSReaderMarksAnUnansweredResolverRequest(t *testing.T) {
	ring := &fakeRing{recs: [][]byte{rawResolver(resolverRequest, 7, 1000, len(varlinkRequest), varlinkRequest)}}
	d := &dnsReader{rd: ring, tracker: names.NewTracker(hostNS)}
	now := time.Unix(1, 0)
	if err := d.drain(now); err != nil {
		t.Fatal(err)
	}
	if !d.Whole(1000, now) {
		t.Fatal("a waiting request marked its account")
	}
	later := now.Add(10 * time.Second)
	if err := d.drain(later); err != nil {
		t.Fatal(err)
	}
	if d.Whole(1000, later) || !d.Whole(1001, later) {
		t.Fatalf("whole after expiry: 1000 %v, 1001 %v", d.Whole(1000, later), d.Whole(1001, later))
	}
}

// Without the resolver program, a name a local resolver gave any program
// may be missing: every account reads "unknown", and the doctor line of
// complete names says why.
func TestDNSReaderWithoutTheResolverProgramNamesUnknown(t *testing.T) {
	d := &dnsReader{rd: &fakeRing{}, tracker: names.NewTracker(hostNS), resolverOff: errors.New("no BTF")}
	if d.Whole(1000, time.Unix(1, 0)) {
		t.Fatal("names read whole without the resolver program")
	}
	c := completeCheck([names.NumWhy]int{}, false, d.resolverOff)
	if c.Status == sensor.OK || !strings.Contains(c.Message, "no BTF") {
		t.Fatalf("%+v", c)
	}
}

// The resolver program shares no table of streams between accounts: one
// account filling such a table could push out another account's waiting
// request and lock it into "name unknown". Every map it writes is either
// per account (the budget) or the ring.
func TestTheResolverProgramKeepsNoSharedStreamTable(t *testing.T) {
	spec := loadTestSpec(t)
	p := spec.Programs[resolverProgram]
	if p == nil {
		t.Fatalf("no program %s", resolverProgram)
	}
	allowed := map[string]bool{dnsEventsMap: true, dnsLostMap: true, dnsDroppedMap: true, dnsAccountsMap: true,
		dnsOtherMap: true, dnsBigMap: true, dnsOwnersMap: true, resolverUIDsMap: true}
	for _, ins := range p.Instructions {
		if name := ins.Reference(); ins.IsLoadFromMap() && !allowed[name] {
			t.Errorf("the resolver program uses the map %s", name)
		}
	}
}
