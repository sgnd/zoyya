package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The maps of the DNS programs.
const (
	dnsEventsMap = "dns_events"
	// dnsLostMap counts, per CPU, the DNS records the ring "dns_events" had
	// no room for: each is a query or an answer that gives no name.
	dnsLostMap = "dns_lost"
	// dnsResolversMap holds the resolvers the DNS programs let through
	// while dnsFilterMap is 1; dnsDroppedMap counts, per CPU, the records
	// they dropped, by why.
	dnsResolversMap = "dns_resolvers"
	dnsFilterMap    = "dns_filter"
	dnsDroppedMap   = "dns_dropped"
	dnsRatesMap     = "dns_rates"
)

// The slots of dnsDroppedMap.
const (
	dnsDropNotResolver = 0
	dnsDropTooMany     = 1
)

// maxKernelResolvers is how many resolvers dnsResolversMap holds: with
// more, the programs let every record through and zoyyad sorts them.
const maxKernelResolvers = 64

// dnsResolver mirrors struct dns_resolver of bpf/sensor.c.
type dnsResolver struct {
	Family uint32
	Addr   [16]byte
}

// resolverKey is the key of a in dnsResolversMap.
func resolverKey(a netip.Addr) dnsResolver {
	a = a.Unmap()
	if a.Is4() {
		k := dnsResolver{Family: afInet}
		b := a.As4()
		copy(k.Addr[:], b[:])
		return k
	}
	return dnsResolver{Family: afInet6, Addr: a.As16()}
}

// dnsEvent mirrors struct dns_event of bpf/sensor.c; a test compares the
// two through the object's BTF.
type dnsEvent struct {
	Cookie     uint64
	Netns      uint64 // dnsCreated: the cookie of the socket's network namespace
	OwnerStart uint64 // the process of the socket's last connect; 0 for none
	OwnerTgid  uint32
	Len        uint32 // bytes of the message in Data
	Addr       [16]byte
	Port       uint16 // host byte order
	Family     uint16
	Dir        uint8
	Protocol   uint8
	Flags      uint8
	Pad        uint8
	WireLen    uint32 // bytes of the message in the packet
	Pad2       uint32
	Data       [names.MaxMessage]byte
}

// dnsRecordSize is the size of one DNS record on its ring.
const dnsRecordSize = 1296

// The directions and flags of a DNS record.
const (
	dnsOut     = 1
	dnsIn      = 2
	dnsCreated = 1
)

// decodeDNS reads one DNS record of its ring. The kernel wrote the record,
// so a fault in it is a mismatch of this build and its object. The packet
// it gives holds a part of raw, which the caller must not change while the
// packet is in use.
func decodeDNS(raw []byte) (names.Packet, error) {
	if len(raw) != dnsRecordSize {
		return names.Packet{}, fmt.Errorf("a DNS record of %d bytes, want %d", len(raw), dnsRecordSize)
	}
	le := binary.LittleEndian
	cookie, netns, ownerStart := le.Uint64(raw[0:]), le.Uint64(raw[8:]), le.Uint64(raw[16:])
	ownerTgid, n := le.Uint32(raw[24:]), le.Uint32(raw[28:])
	port, family := le.Uint16(raw[48:]), le.Uint16(raw[50:])
	dir, proto, flags := raw[52], raw[53], raw[54]
	var ip netip.Addr
	switch family {
	case afInet:
		ip = netip.AddrFrom4([4]byte(raw[32:36]))
	case afInet6:
		ip = netip.AddrFrom16([16]byte(raw[32:48])).Unmap()
	default:
		return names.Packet{}, fmt.Errorf("a DNS record of address family %d", family)
	}
	if dir != dnsOut && dir != dnsIn || proto != 6 && proto != 17 || flags&^dnsCreated != 0 || n == 0 || n > names.MaxMessage {
		return names.Packet{}, fmt.Errorf("a DNS record of direction %d, protocol %d, flags %#x, %d bytes", dir, proto, flags, n)
	}
	p := names.Packet{Out: dir == dnsOut, Cookie: cookie, Peer: netip.AddrPortFrom(ip, port), TCP: proto == 6,
		Payload: raw[64 : 64+n], Cut: le.Uint32(raw[56:]) > n}
	if flags&dnsCreated != 0 {
		p.Netns = netns
	}
	if ownerStart != 0 {
		p.Owner = sensor.ProcessKey{PID: ownerTgid, Start: ownerStart}
	}
	return p, nil
}

// ringReader is what the DNS reader needs of a ring: *ringbuf.Reader.
type ringReader interface {
	ReadInto(*ringbuf.Record) error
	SetDeadline(time.Time)
	AvailableBytes() int
}

// The pace of the DNS reader.
const (
	// dnsIdle is how long the reader of the connect ring waits for a
	// record before it reads the DNS ring anyway, so the DNS ring does not
	// fill while no connect comes.
	dnsIdle = 200 * time.Millisecond
	// dnsBatch bounds the DNS records one read takes, so a flood of them
	// cannot hold up the connect records.
	dnsBatch = 4096
	// resolversEvery is how often the files of the resolvers are read again.
	resolversEvery = 30 * time.Second
)

// resolverFiles name the resolvers the machine is configured to use: the
// resolv.conf every resolver library reads, and the upstream servers
// systemd-resolved writes when it runs.
var resolverFiles = []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"}

// readResolvers reads the resolvers of files; a file that is not there
// names none.
func readResolvers(files []string) []netip.Addr {
	var out []netip.Addr
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, a := range names.ParseResolvConf(b) {
			if !contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

func contains(list []netip.Addr, a netip.Addr) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// resolverMap is what kernelResolvers needs of a map: *ebpf.Map.
type resolverMap interface {
	Put(key, value any) error
	Delete(key any) error
}

// kernelResolvers returns the function that gives the DNS programs the
// resolvers: it turns the filter off, replaces the resolvers it wrote
// before (the map is not pinned, so it starts empty), and turns the filter
// on again only when every resolver fits. While it is off the programs let
// every record through, so a failed write never drops an answer of a
// resolver.
func kernelResolvers(resolvers, filter resolverMap) func([]netip.Addr) error {
	var written []dnsResolver
	return func(addrs []netip.Addr) error {
		if err := filter.Put(uint32(0), uint32(0)); err != nil {
			return err
		}
		for len(written) > 0 {
			if err := resolvers.Delete(written[0]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			written = written[1:]
		}
		if len(addrs) == 0 || len(addrs) > maxKernelResolvers {
			return nil
		}
		for _, a := range addrs {
			k := resolverKey(a)
			if err := resolvers.Put(k, uint8(1)); err != nil {
				return err
			}
			written = append(written, k)
		}
		return filter.Put(uint32(0), uint32(1))
	}
}

// dnsReader reads the DNS ring into the tracker. Only the reader of the
// connect ring uses it: before each connect record, and when no record
// came for dnsIdle.
type dnsReader struct {
	rd      ringReader
	tracker *names.Tracker
	rec     ringbuf.Record
	// resolvers reads the resolvers again; nil: they were given and stay.
	resolvers func() []netip.Addr
	nextRead  time.Time
	// lost reads how many DNS records the ring had no room for; nil: none
	// can be lost (tests).
	lost func() (uint64, error)
	// turnedAway reads how many queries the programs dropped past their
	// sender's share; nil: none (tests).
	turnedAway func() (uint64, error)
	// setKernel gives the programs the resolvers; nil: no programs (tests).
	setKernel func([]netip.Addr) error
	// The counts of lost records and of queries the programs turned away
	// at the last read.
	lostSeen, turnedSeen uint64
}

// gap notes at now that a read let a record go whose address is not known.
func (d *dnsReader) gap(now time.Time) { d.tracker.NoteGap(now) }

// Whole tells whether the names the tracker holds at now for ip are all
// the names DNS answers gave. They are not when a read let a record go
// whose address is not known (lost on the ring, a read cut at dnsBatch)
// within names.MaxLife before now: a name lost then could still be held by
// now had it come in. Nor are they while ip is in the tracker's loss set:
// an answer gave ip for a name whose query was turned away, and no whole
// answer for that name gave it since.
func (d *dnsReader) Whole(ip netip.Addr, now time.Time) bool {
	at := d.tracker.GapAt()
	return (at.IsZero() || now.Sub(at) >= names.MaxLife) && !d.tracker.Lost(ip, now)
}

// mark notes at now what the last read let go: records lost on the ring,
// or a read cut at its limit, make every address lack a name; queries
// turned away make the addresses of answers that matched no query lack
// it. A count that cannot be read counts as a loss.
func (d *dnsReader) mark(cut bool, now time.Time) {
	gap := cut
	if d.lost != nil {
		n, err := d.lost()
		if err != nil || n != d.lostSeen {
			gap = true
		}
		if err == nil {
			d.lostSeen = n
		}
	}
	turned := false
	if d.turnedAway != nil {
		n, err := d.turnedAway()
		if err != nil || n != d.turnedSeen {
			turned = true
		}
		if err == nil {
			d.turnedSeen = n
		}
	}
	if !d.tracker.Settle(turned, now) {
		gap = true
	}
	if gap {
		d.gap(now)
	}
}

// setResolvers gives the tracker, and the programs, the resolvers.
func (d *dnsReader) setResolvers(addrs []netip.Addr) {
	d.tracker.SetResolvers(addrs)
	if d.setKernel != nil {
		_ = d.setKernel(d.tracker.Resolvers()) // on an error the programs let every record through
	}
}

// drain reads every DNS record on the ring, at most dnsBatch, into the
// tracker, as seen at now, and reads the resolvers again when they are
// due.
func (d *dnsReader) drain(now time.Time) error {
	if d.resolvers != nil && !now.Before(d.nextRead) {
		d.setResolvers(d.resolvers())
		d.nextRead = now.Add(resolversEvery)
	}
	if d.rd.AvailableBytes() == 0 {
		d.mark(false, now)
		return nil
	}
	// A deadline in the past: read what is there, then stop.
	d.rd.SetDeadline(time.Unix(1, 0))
	for range dnsBatch {
		err := d.rd.ReadInto(&d.rec)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ringbuf.ErrClosed) {
			d.mark(false, now)
			return nil
		}
		if err != nil {
			d.gap(now)
			return fmt.Errorf("reading the DNS ring: %w", err)
		}
		p, err := decodeDNS(d.rec.RawSample)
		if err != nil {
			d.gap(now)
			return err
		}
		d.tracker.Packet(p, now)
	}
	d.mark(d.rd.AvailableBytes() > 0, now)
	return nil
}

// dnsHelpers are the helpers the DNS programs call.
var dnsHelpers = []asm.BuiltinFunc{asm.FnSkbLoadBytes, asm.FnGetSocketCookie, asm.FnMapLookupElem,
	asm.FnRingbufReserve, asm.FnRingbufSubmit, asm.FnRingbufDiscard,
	asm.FnMapUpdateElem, asm.FnKtimeGetNs}

// probeNames tells whether the kernel has what the DNS programs need: the
// program type cgroup_skb, its two hooks and its helpers. They are not
// among the features the sensor requires: without them it runs, and no
// connection gets a host name.
func probeNames(k kernelFeatures) error {
	no := func(what string, err error) error {
		if errors.Is(err, ebpf.ErrNotSupported) {
			return errors.New("the kernel lacks " + what)
		}
		return fmt.Errorf("the probe for %s failed: %v", what, err)
	}
	if err := k.ProgramType(ebpf.CGroupSKB); err != nil {
		return no("program type cgroup_skb", err)
	}
	for _, a := range dnsAttachments {
		if err := k.AttachType(a.typ, a.attach); err != nil {
			return no("hook "+a.hook, err)
		}
	}
	for _, fn := range dnsHelpers {
		if err := k.Helper(ebpf.CGroupSKB, fn); err != nil {
			return no("helper "+helperNames[fn]+" in cgroup_skb", err)
		}
	}
	return nil
}

// namesCheck is the doctor line of the host names: where they come from,
// how many answers gave names, and how many DNS packets gave none, by why.
// off is why no connection gets a name: the DNS programs do not run, or
// the host network namespace is not known.
func namesCheck(off error, resolvers []netip.Addr, gave uint64, ign names.Ignored, dropped kernelDrops) sensor.Check {
	const name = "host names"
	if off != nil {
		return sensor.Check{Name: name, Message: "no connection gets a host name: " + off.Error(),
			Fix: "run zoyyad in the host's network namespace, on a kernel whose cgroup_skb programs load, as the kernels zoyya is tested on (5.15 to 6.18) do; " +
				"until then a rule by host name matches nothing, and a deny rule by address still holds"}
	}
	if len(resolvers) == 0 {
		return sensor.Check{Name: name, Message: "no connection gets a host name: neither " + strings.Join(resolverFiles, " nor ") + " names a resolver",
			Fix: "configure the machine's resolvers; until then a rule by host name matches nothing"}
	}
	list := make([]string, len(resolvers))
	for i, a := range resolvers {
		list[i] = a.String()
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: fmt.Sprintf(
		"names come from DNS answers of %s to sockets of the host network namespace: %d answer(s) gave names; "+
			"DNS packets that gave none: %d from a socket of another network namespace or made before zoyyad started, "+
			"%d not from a resolver, %d with no query that matched, %d not readable, %d past the %d queries that may wait or the %d of one program; "+
			"dropped in the kernel: %d not from a resolver, %d queries past the share of one program",
		strings.Join(list, ", "), gave, ign.NotHost, ign.NotResolver, ign.NoQuery, ign.Unreadable, ign.TooMany, names.MaxQueries,
		names.QueriesPerSender, dropped.notResolver, dropped.tooMany)}
}

// kernelDrops are the DNS records the programs dropped before the ring.
type kernelDrops struct {
	notResolver, tooMany uint64
}

// completeCheck is the doctor line, also shown by status, of whether host
// names may be missing after a DNS loss: since gapAt (zero: none) for every
// address, and for lost addresses one by one. While they may be missing, a
// rule by host that holds back still matches, and one that allows does not.
func completeCheck(gapAt time.Time, lost int, now time.Time) sensor.Check {
	const fix = "a DNS record was lost or a query turned away, so a host allow rule does not match these addresses until a fresh answer comes; " +
		"if this stays, look in `zoyya doctor` for the program that sends too many DNS queries"
	if !gapAt.IsZero() && now.Sub(gapAt) < names.MaxLife {
		return sensor.Check{Name: sensor.NamesCompleteCheck, Fix: fix, Message: fmt.Sprintf(
			"host names may be missing for every address until %s: a DNS record was lost at %s",
			gapAt.Add(names.MaxLife).UTC().Format(time.RFC3339), gapAt.UTC().Format(time.RFC3339))}
	}
	if lost > 0 {
		return sensor.Check{Name: sensor.NamesCompleteCheck, Fix: fix, Message: fmt.Sprintf(
			"host names may be missing for %d address(es), each until a fresh answer for it comes", lost)}
	}
	return sensor.Check{Name: sensor.NamesCompleteCheck, Status: sensor.OK, Message: "no DNS answer was lost: host names are complete"}
}

// dnsLostCheck is the doctor line of the DNS records lost since the
// programs were attached.
func dnsLostCheck(n uint64, err error) sensor.Check {
	return lostLine("lost DNS records", n, err,
		fmt.Sprintf("%d DNS query or answer record(s) since zoyyad started were lost: the ring was full, and those answers gave no name", n),
		"no DNS record was lost since zoyyad started")
}
