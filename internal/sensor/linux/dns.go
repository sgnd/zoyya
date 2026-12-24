package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sgnd/zoyya/internal/account"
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
	// dnsAccountsMap holds what each account put on the ring and lost,
	// dnsOtherMap the one slot of the accounts past it, and dnsBigMap the
	// accounts with the larger budget.
	dnsAccountsMap = "dns_accounts"
	dnsOtherMap    = "dns_other_accounts"
	dnsBigMap      = "dns_big"
	// dnsOwnersMap maps the uids of each subuid range to its owner.
	dnsOwnersMap = "dns_owners"
)

// maxOwnerPrefixes is how many uid prefixes dnsOwnersMap holds.
const maxOwnerPrefixes = 65536

// dnsOwnerKey mirrors struct dns_owner_key of bpf/sensor.c: a uid prefix,
// the uid in network byte order.
type dnsOwnerKey struct {
	PrefixLen uint32
	UID       [4]byte
}

// kernelAccount is the key of account a in the DNS programs' maps: its uid,
// or for a range with no owner in /etc/passwd the range's first uid.
func kernelAccount(a account.ID) uint32 { return uint32(a) }

// rangesOverflow is the one account of every uid of the subuid ranges when
// they need more prefixes than the programs' map holds. No account has it:
// (uid_t)-2 is never given out.
const rangesOverflow = 0xFFFFFFFE

// ownerPrefixes are the uid prefixes that cover ranges, each mapped to the
// kernel key of its range's owner. It returns false when they do not fit
// in max.
func ownerPrefixes(ranges []account.Range, max int) (map[dnsOwnerKey]uint32, bool) {
	out := make(map[dnsOwnerKey]uint32)
	for _, r := range ranges {
		if !addPrefixes(out, r.Start, r.Start+r.Count, kernelAccount(r.Owner), max) {
			return nil, false
		}
	}
	return out, true
}

// addPrefixes puts the aligned uid blocks that cover [start, end) into out,
// mapped to owner; false when out would hold more than max.
func addPrefixes(out map[dnsOwnerKey]uint32, start, end uint64, owner uint32, max int) bool {
	end = min(end, 1<<32)
	for start < end {
		// The largest aligned block from start that stays below end.
		size := uint64(1)
		for size < 1<<32 && start%(size*2) == 0 && start+size*2 <= end {
			size *= 2
		}
		k := dnsOwnerKey{PrefixLen: 32 - uint32(bits.TrailingZeros64(size))}
		binary.BigEndian.PutUint32(k.UID[:], uint32(start))
		out[k] = owner
		if len(out) > max {
			return false
		}
		start += size
	}
	return true
}

// owners is how the programs were last told to count uids: by the owner of
// each subuid range, or, when the ranges did not fit, every uid from the
// first range's start to the last range's end as rangesOverflow. That span
// may hold a uid of no range, which then shares the overflow account too:
// the side that fails closed.
type owners struct {
	ranges   []account.Range
	overflow bool
	lo, hi   uint64 // the span of the ranges, end past the last
}

// of is the account uid counts as, as the programs count it.
func (o owners) of(uid uint32) uint32 {
	if o.overflow {
		if u := uint64(uid); u >= o.lo && u < o.hi {
			return rangesOverflow
		}
		return uid
	}
	return kernelAccount(account.In(o.ranges, uid))
}

// span is the uids from the lowest range start to the highest range end.
func span(ranges []account.Range) (lo, hi uint64) {
	for i, r := range ranges {
		if i == 0 || r.Start < lo {
			lo = r.Start
		}
		hi = max(hi, r.Start+r.Count)
	}
	return lo, min(hi, 1<<32)
}

// countAs is how the programs count uids for ranges: by owner when the
// prefixes fit in max, and else every uid of their span as rangesOverflow,
// which at most 64 prefixes cover. It returns the prefixes too.
func countAs(ranges []account.Range, max int) (owners, map[dnsOwnerKey]uint32) {
	if p, ok := ownerPrefixes(ranges, max); ok {
		return owners{ranges: ranges}, p
	}
	lo, hi := span(ranges)
	p := make(map[dnsOwnerKey]uint32)
	addPrefixes(p, lo, hi, rangesOverflow, 64) // a span never needs more
	return owners{overflow: true, lo: lo, hi: hi}, p
}

// ownerMap is what writeOwners needs of a map: *ebpf.Map.
type ownerMap interface {
	Put(key, value any) error
	Delete(key any) error
}

// writeOwners returns the function that writes ranges to m, in place of
// the prefixes it wrote before (countAs), and says how the programs now
// count uids. On an error some prefixes may be missing.
func writeOwners(m ownerMap) func([]account.Range) (owners, error) {
	written := map[dnsOwnerKey]uint32{}
	return func(ranges []account.Range) (owners, error) {
		o, want := countAs(ranges, maxOwnerPrefixes)
		var err error
		for k, v := range want {
			if w, ok := written[k]; ok && w == v {
				continue
			}
			if perr := m.Put(k, v); perr != nil {
				err = errors.Join(err, perr)
				continue
			}
			written[k] = v
		}
		for k := range written {
			if _, keep := want[k]; !keep {
				if derr := m.Delete(k); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
					err = errors.Join(err, derr)
					continue
				}
				delete(written, k)
			}
		}
		return o, err
	}
}

// The slots of dnsDroppedMap.
const (
	dnsDropNotResolver = 0
	dnsDropOver        = 1
)

// The bounds of the DNS programs: dnsAccountsMap's size, the budget of an
// account a second, and that of an account in dnsBigMap.
const (
	maxDNSAccounts = 4096
	dnsRecords     = 256
	dnsRecordsBig  = 2048
)

// dnsAccount mirrors struct dns_account of bpf/sensor.c.
type dnsAccount struct {
	Since, N   uint64
	Over, Full uint64 // records dropped past the budget, and lost on a full ring, since the load
}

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
	UID        uint32 // the account that owns the socket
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
		Payload: raw[64 : 64+n], UID: le.Uint32(raw[60:])}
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
	// setKernel gives the programs the resolvers; nil: no programs (tests).
	setKernel func([]netip.Addr) error
	// ranges reads the subuid ranges again with the resolvers, and
	// setOwners gives them to the programs; nil: none (tests).
	ranges    func(time.Time) []account.Range
	setOwners func([]account.Range) (owners, error)
	// owners is how the programs were last told to count uids: a connect
	// counts as its uid's account the same way.
	owners owners
	// stale is how the programs counted before a write of the ranges that
	// failed, which may still hold for some uids.
	stale []owners
	// relays are the accounts of local resolvers other than root, which
	// fetch names for every account (nss-resolve, nscd).
	relays []uint32
	// lost and over read how many DNS records the ring had no room for,
	// and how many the programs dropped past an account's budget; nil:
	// none (tests).
	lost, over func() (uint64, error)
	// accounts reads what each account lost, and what the accounts past
	// the kernel's map lost together.
	accounts func() (map[uint32]dnsAccount, dnsAccount, error)
	// What the last read saw: the two counts, each account's losses, and
	// the accounts that had a DNS record in this read and the one before.
	lostSeen, overSeen uint64
	accSeen            map[uint32]dnsAccount
	otherSeen          dnsAccount
	seen, seenBefore   map[uint32]bool
}

// Whole tells whether the names the tracker holds at now are all the names
// DNS answers gave, for a connect of uid with names: none of the DNS
// records of its account (the owner of its subuid range) was lost within
// names.MaxLife (names.Losses). Another account's loss does not count,
// since the names that matter to a connect are the ones its own account
// asked for, with one exception: a local resolver asks for every account
// that resolves through it rather than over port 53, so while a resolver's
// account is marked, a connect with no name of its own (Own) is not whole.
func (d *dnsReader) Whole(uid uint32, names []sensor.Name, now time.Time) bool {
	losses := d.tracker.Losses()
	if losses.Lost(d.owners.of(uid), now) {
		return false
	}
	for _, o := range d.stale {
		if losses.Lost(o.of(uid), now) {
			return false
		}
	}
	if slices.ContainsFunc(names, func(n sensor.Name) bool { return n.Own }) {
		return true
	}
	return !slices.ContainsFunc(d.relays, func(r uint32) bool { return losses.Lost(r, now) })
}

// mark charges at now each DNS record the last read let go to its
// account: dropped past the budget, or lost on a full ring. When a count
// or the accounts cannot be read, every account that had a DNS record in
// this read or the one before is charged. It also drops the marks that
// ended.
func (d *dnsReader) mark(now time.Time) {
	losses := d.tracker.Losses()
	changed, unread := false, false
	for _, c := range []struct {
		read func() (uint64, error)
		seen *uint64
	}{{d.lost, &d.lostSeen}, {d.over, &d.overSeen}} {
		if c.read == nil {
			continue
		}
		n, err := c.read()
		if err != nil {
			unread = true
		} else if n != *c.seen {
			changed, *c.seen = true, n
		}
	}
	if (changed || unread) && d.accounts != nil {
		acc, other, err := d.accounts()
		if err == nil {
			d.charge(acc, other, now)
		} else {
			unread = true
		}
	} else if changed {
		unread = true
	}
	if unread {
		for _, set := range []map[uint32]bool{d.seen, d.seenBefore} {
			for uid := range set {
				losses.Lose(uid, names.WhyUnread, now)
			}
		}
	}
	d.seenBefore, d.seen = d.seen, nil
	losses.Prune(now)
}

// charge marks each account whose losses grew since the last read.
func (d *dnsReader) charge(acc map[uint32]dnsAccount, other dnsAccount, now time.Time) {
	losses := d.tracker.Losses()
	for uid, a := range acc {
		was := d.accSeen[uid]
		switch {
		case a.Full != was.Full:
			losses.Lose(uid, names.WhyFull, now)
		case a.Over != was.Over:
			losses.Lose(uid, names.WhyOver, now)
		}
	}
	if other.Full != d.otherSeen.Full || other.Over != d.otherSeen.Over {
		why := names.WhyOver
		if other.Full != d.otherSeen.Full {
			why = names.WhyFull
		}
		known := make(map[uint32]bool, len(acc))
		for uid := range acc {
			known[uid] = true
		}
		losses.LoseOthers(known, why, now)
	}
	d.accSeen, d.otherSeen = acc, other
}

// resolverAccounts are the accounts local resolvers run as: those that
// fetch names for every account over port 53 (systemd-resolved, unbound,
// dnsmasq, BIND), and nscd, which caches them.
var resolverAccounts = []string{"systemd-resolve", "unbound", "dnsmasq", "named", "bind", "nscd", "unscd"}

// dnsAccounts are the accounts with the larger DNS budget, root and the
// local resolvers that lookup finds, and of those the relays: the
// resolvers, whose loss makes borrowed names unknown.
func dnsAccounts(lookup func(name string) (uint32, bool)) (big, relays []uint32) {
	big = []uint32{0}
	for _, name := range resolverAccounts {
		if uid, ok := lookup(name); ok && uid != 0 && !slices.Contains(big, uid) {
			big = append(big, uid)
			relays = append(relays, uid)
		}
	}
	return big, relays
}

// lookupAccount finds the uid of a login name on this machine.
func lookupAccount(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(id), err == nil
}

// setRelays names the local resolvers' accounts, to the reader and to the
// losses.
func (d *dnsReader) setRelays(relays []uint32) {
	d.relays = relays
	d.tracker.Losses().SetRelays(relays)
}

// setRanges gives the programs the subuid ranges, and counts connects as
// the programs count their uids. A write that failed may leave the
// programs between the old prefixes and the new: the reader then keeps
// both ways and a connect is marked when either way's account is.
func (d *dnsReader) setRanges(ranges []account.Range) {
	if d.setOwners == nil {
		d.owners, _ = countAs(ranges, maxOwnerPrefixes)
		return
	}
	o, err := d.setOwners(ranges)
	if err != nil {
		d.stale = append(d.stale[:0], d.owners)
	} else {
		d.stale = d.stale[:0]
	}
	d.owners = o
}

// setResolvers gives the tracker, and the programs, the resolvers.
func (d *dnsReader) setResolvers(addrs []netip.Addr) {
	d.tracker.SetResolvers(addrs)
	if d.setKernel != nil {
		_ = d.setKernel(d.tracker.Resolvers()) // on an error the programs let every record through
	}
}

// drain reads the DNS records on the ring into the tracker, as seen at
// now, and reads the resolvers again when they are due. It takes the
// records that were there when it began, and so every answer that came
// before the connect it reads for; records that come meanwhile wait for
// the next read. A connect thus never misses an answer that is still on
// the ring.
func (d *dnsReader) drain(now time.Time) error {
	if d.resolvers != nil && !now.Before(d.nextRead) {
		d.setResolvers(d.resolvers())
		d.nextRead = now.Add(resolversEvery)
		if d.ranges != nil {
			d.setRanges(d.ranges(now))
		}
	}
	// Each record takes at least dnsRecordSize bytes on the ring.
	limit := d.rd.AvailableBytes() / dnsRecordSize
	if limit > 0 {
		// A deadline in the past: read what is there, then stop.
		d.rd.SetDeadline(time.Unix(1, 0))
	}
	for range limit {
		err := d.rd.ReadInto(&d.rec)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ringbuf.ErrClosed) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading the DNS ring: %w", err)
		}
		p, err := decodeDNS(d.rec.RawSample)
		if err != nil {
			return err
		}
		if d.seen == nil {
			d.seen = make(map[uint32]bool)
		}
		d.seen[p.UID] = true
		d.tracker.Packet(p, now)
	}
	d.mark(now)
	return nil
}

// dnsHelpers are the helpers the DNS programs call.
var dnsHelpers = []asm.BuiltinFunc{asm.FnSkbLoadBytes, asm.FnGetSocketCookie, asm.FnMapLookupElem,
	asm.FnRingbufReserve, asm.FnRingbufSubmit, asm.FnRingbufDiscard,
	asm.FnMapUpdateElem, asm.FnKtimeGetNs, asm.FnGetSocketUid}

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
			"%d not from a resolver, %d with no query that matched, %d not readable, %d past the %d queries that may wait or the %d of one account; "+
			"dropped in the kernel: %d not from a resolver, %d records past the budget of one account",
		strings.Join(list, ", "), gave, ign.NotHost, ign.NotResolver, ign.NoQuery, ign.Unreadable, ign.TooMany, names.MaxQueries,
		names.QueriesPerAccount, dropped.notResolver, dropped.over)}
}

// kernelDrops are the DNS records the programs dropped before the ring.
type kernelDrops struct {
	notResolver, over uint64
}

// completeCheck is the doctor line, also shown by status, of the accounts
// whose host names may be missing after a DNS loss, by reason, each until
// names.MaxLife after its last loss. While they may be missing, a rule by
// host that holds back still matches the account's connects, and one that
// allows does not.
func completeCheck(byWhy [names.NumWhy]int, others bool) sensor.Check {
	var parts []string
	for w := range names.NumWhy {
		if byWhy[w] > 0 {
			parts = append(parts, fmt.Sprintf("%d account(s): %s", byWhy[w], w.Text()))
		}
	}
	if others {
		parts = append(parts, fmt.Sprintf("every account past the first %d with DNS traffic", maxDNSAccounts))
	}
	if len(parts) == 0 {
		return sensor.Check{Name: sensor.NamesCompleteCheck, Status: sensor.OK, Message: "no DNS answer was lost: host names are complete"}
	}
	return sensor.Check{Name: sensor.NamesCompleteCheck, Message: fmt.Sprintf(
		"host names may be missing for the connects of %s, each for %s after its last loss",
		strings.Join(parts, "; "), names.MaxLife),
		Fix: "a host allow rule does not match these accounts' connects until then; " +
			"if it stays, look for the account that sends the most DNS queries"}
}

// dnsLostCheck is the doctor line of the DNS records lost since the
// programs were attached.
func dnsLostCheck(n uint64, err error) sensor.Check {
	return lostLine("lost DNS records", n, err,
		fmt.Sprintf("%d DNS query or answer record(s) since zoyyad started were lost: the ring was full, and those answers gave no name", n),
		"no DNS record was lost since zoyyad started")
}
