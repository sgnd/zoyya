package linux

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// The table, as `nft list table inet zoyya` shows it:
//
//	set flood_unit {
//		type cgroupsv2; size 65535; flags dynamic,timeout; timeout 1m;
//	}
//	set flood {
//		type uid; size 65535; flags dynamic,timeout; timeout 1m;
//	}
//	chain output {
//		type filter hook output priority filter; policy accept;
//		socket cgroupv2 level L <zoyyad's cgroup> accept
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } update @flood_unit { socket cgroupv2 level 2 limit rate over 500/second burst 1000 packets } drop
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } socket cgroupv2 level 2 queue flags bypass to N
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } update @flood { meta skuid limit rate over 500/second burst 1000 packets } drop
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } queue flags bypass to N
//	}
//
// The chain's policy is accept. The flood rules drop the new flows of one
// unit past its limit (design, section 6), in every mode, so one unit
// cannot fill the queue for the others. A unit is the
// socket's cgroup two levels below the root (floodLevel): under systemd
// one service (system.slice/sshd.service), one container or machine, or
// one person (user.slice/user-1000.slice, which holds every session of
// that login and the processes it runs under its subordinate uids). Only
// root makes cgroups at that level, so a person cannot spread a flood over
// units of their own. A socket whose cgroup is not that deep (the root
// cgroup, init.scope) has no unit: the next two rules take it, keyed by
// the socket's uid. A packet with no socket has neither and passes the
// flood rules. Every other packet is accepted or queued with bypass: with
// no program on the queue, as after a crash, the kernel passes it (bypass)
// and the fail map holds the mode; with the queue full, the queue's
// fail-open flag passes it in silent-allow only, and a strict mode drops
// it (passesWhenFull).
//
// ts decides the queue rules (queueRules): with bypass in an open mode;
// in a strict mode with bypass only for the allow list, so that with no
// reader (at start, between a queue's end and its restart, across an
// upgrade or after a crash) every other new flow is dropped.
func queueRuleset(c *nftables.Conn, num uint16, ownLevel uint32, ownID uint64, ts tableState) error {
	t := &nftables.Table{Name: service.QueueTable, Family: nftables.TableFamilyINet}
	// Add, delete, add: one batch that replaces a table a crash left
	// behind, or makes it new.
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)
	accept := nftables.ChainPolicyAccept
	ch := c.AddChain(&nftables.Chain{Name: "output", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	// zoyyad's own sockets never wait on zoyyad.
	c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: ownExprs(ownLevel, ownID)})
	unit := &nftables.Set{Table: t, Name: "flood_unit", KeyType: nftables.TypeCGroupV2, Dynamic: true,
		HasTimeout: true, Timeout: floodLife}
	if err := c.AddSet(unit, nil); err != nil {
		return err
	}
	flood := &nftables.Set{Table: t, Name: "flood", KeyType: nftables.TypeUID, Dynamic: true,
		HasTimeout: true, Timeout: floodLife}
	if err := c.AddSet(flood, nil); err != nil {
		return err
	}
	// An anonymous set binds to one rule only, so each rule has its own.
	var setErr error
	newProtos := func() *nftables.Set {
		protos := &nftables.Set{Table: t, Anonymous: true, Constant: true, KeyType: nftables.TypeInetProto}
		if err := c.AddSet(protos, []nftables.SetElement{
			{Key: []byte{protoTCP}}, {Key: []byte{protoUDP}}, {Key: []byte{protoICMP}}, {Key: []byte{protoICMPv6}},
		}); err != nil && setErr == nil {
			setErr = err
		}
		return protos
	}
	for _, exprs := range queueRules(num, ts, newProtos, unit, flood) {
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: exprs})
	}
	return setErr
}

// tableState is what the queue's table holds for the mode in force: its
// fail action, and the allow list of a strict mode.
type tableState struct {
	closed    bool
	localhost bool         // allow-localhost
	resolvers []netip.Addr // allow-dns: port 53 of these, sorted
	// labels: the unit's queue rules write the unit into the conntrack
	// labels (unitLabelExprs); only where the kernel has them.
	labels bool
}

// tableFor is the table state of the fail state f with the resolvers of
// allow-dns.
func tableFor(f sensor.FailState, resolvers []netip.Addr) tableState {
	ts := tableState{closed: f.Closed, localhost: f.Closed && f.AllowLocalhost}
	if f.Closed && f.AllowDNS {
		for _, r := range resolvers {
			ts.resolvers = append(ts.resolvers, r.Unmap())
		}
		slices.SortFunc(ts.resolvers, func(a, b netip.Addr) int { return a.Compare(b) })
		ts.resolvers = slices.Compact(ts.resolvers)
	}
	return ts
}

// key tells two table states apart.
func (ts tableState) key() string { return fmt.Sprint(ts.closed, ts.localhost, ts.resolvers) }

// allowDst is one destination of the allow list: an address prefix, and
// for a resolver its protocol (port 53).
type allowDst struct {
	p     netip.Prefix
	proto byte // 0: any (loopback)
}

func (ts tableState) allowList() []allowDst {
	var l []allowDst
	if ts.localhost {
		l = append(l, allowDst{p: netip.MustParsePrefix("127.0.0.0/8")}, allowDst{p: netip.MustParsePrefix("::1/128")})
	}
	for _, r := range ts.resolvers {
		for _, proto := range []byte{protoTCP, protoUDP} {
			l = append(l, allowDst{p: netip.PrefixFrom(r, r.BitLen()), proto: proto})
		}
	}
	return l
}

// queueRules are the rules after zoyyad's own: the unit's flood drop, the
// unit's queue, the uid's flood drop, the uid's queue. In a strict mode
// each queue is a rule with bypass per destination of the allow list, then
// one without bypass for every other new flow.
func queueRules(num uint16, ts tableState, newProtos func() *nftables.Set, unit, flood *nftables.Set) [][]expr.Any {
	queue := func(withUnit bool) [][]expr.Any {
		head := func() []expr.Any {
			e := newFlowExprs(newProtos())
			if withUnit {
				e = append(e, unitExpr())
				if ts.labels {
					e = append(e, unitLabelExprs()...)
				}
			}
			return e
		}
		if !ts.closed {
			return [][]expr.Any{append(head(), &expr.Queue{Num: num, Flag: expr.QueueFlagBypass})}
		}
		var rules [][]expr.Any
		for _, d := range ts.allowList() {
			rules = append(rules, append(append(head(), daddrMatch(d.p, d.proto)...), &expr.Queue{Num: num, Flag: expr.QueueFlagBypass}))
		}
		return append(rules, append(head(), &expr.Queue{Num: num}))
	}
	rules := [][]expr.Any{unitFloodExprs(newProtos(), unit)}
	rules = append(rules, queue(true)...)
	rules = append(rules, floodExprs(newProtos(), flood))
	return append(rules, queue(false)...)
}

// daddrMatch: `ip daddr P` or `ip6 daddr P`; with proto (TCP or UDP) also
// `meta l4proto proto th dport 53`.
func daddrMatch(p netip.Prefix, proto byte) []expr.Any {
	family, off := byte(unix.NFPROTO_IPV4), uint32(16)
	if p.Addr().Is6() {
		family, off = unix.NFPROTO_IPV6, 24
	}
	addr := p.Addr().AsSlice()
	mask := net.CIDRMask(p.Bits(), len(addr)*8)
	masked := make([]byte, len(addr))
	for i := range addr {
		masked[i] = addr[i] & mask[i]
	}
	e := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: uint32(len(addr))},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(addr)), Mask: mask, Xor: make([]byte, len(addr))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: masked},
	}
	if proto != 0 {
		e = append(e,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(53)})
	}
	return e
}

// keepTable tells whether the table stays when the queue ends: in a strict
// mode after an error (byError: zoyyad still runs and starts it again), or
// after a clean stop while the unit stays enabled (a restart, an upgrade).
// A stop for a removal or an uninstall (the unit disabled first) and an
// open mode remove it.
//
// enabled is called only when its answer decides.
func keepTable(f sensor.FailState, byError bool, enabled func() bool) bool {
	return f.Closed && (byError || enabled())
}

// endAction is what a queue's end does with its table and the fail map.
type endAction uint8

const (
	endRemove         endAction = iota // an open mode: the table goes
	endKeep                            // a strict mode that must hold: the table stays
	endOpenThenRemove                  // a strict mode, the unit surely disabled: the fail map opens, then the table goes
)

func (a endAction) String() string {
	return [...]string{"remove", "keep", "open, then remove"}[a]
}

// endActionFor decides a queue's end in the fail state f (keepTable): a
// strict mode the person took the unit off (disable or mask, then stop)
// opens on purpose, the fail map first, so that the network is open, not
// open for up to 3 seconds and then closed by a heartbeat gone stale.
func endActionFor(f sensor.FailState, byError bool, enabled func() bool) endAction {
	switch {
	case keepTable(f, byError, enabled):
		return endKeep
	case f.Closed:
		return endOpenThenRemove
	}
	return endRemove
}

// unitEnabled tells whether zoyyad's unit stays enabled, as systemd
// answers `systemctl is-enabled`: a removal or an uninstall disables it
// before the stop, a restart or an upgrade does not. The answer goes to
// the journal.
func unitEnabled(log func(string, ...any)) bool {
	var answer string
	enabled := enabledFrom(func() (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "systemctl", "is-enabled", service.UnitName)
		// A systemctl that hangs is killed at the deadline; WaitDelay ends
		// the wait for its output then, also when a child of it holds the
		// pipe, so the stop never waits longer.
		cmd.WaitDelay = 500 * time.Millisecond
		out, err := cmd.Output()
		answer = strings.TrimSpace(string(out))
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			answer = fmt.Sprintf("%q (%v)", answer, err)
		}
		return string(out), err
	})
	log("zoyyad: queue: systemctl is-enabled says %s; the table %s", answer, map[bool]string{true: "stays", false: "goes"}[enabled])
	return enabled
}

// enabledFrom reads the text answer of is-enabled. Only a sure "disabled"
// or "masked" counts as not enabled; any other answer, an error (a bus that
// does not answer, a timeout, no systemctl) or no answer counts as
// enabled, so the table stays and holds rather than open a strict mode.
func enabledFrom(isEnabled func() (string, error)) bool {
	out, _ := isEnabled()
	switch strings.TrimSpace(out) {
	case "disabled", "masked", "masked-runtime":
		return false
	}
	return true
}

// The limit of new flows of one unit (or of one uid with no unit) before
// the queue: the start values of the design (section 6). An entry ends
// floodLife after its last new flow. floodLevel is the cgroup level of a
// unit: below the root, a slice and then its service, scope or user slice.
const (
	floodLevel = unitLevel
	floodRate  = 500
	floodBurst = 1000
	floodLife  = time.Minute
)

// newFlowExprs: `ct state new meta l4proto @protos`.
func newFlowExprs(protos *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Lookup{SourceRegister: 1, SetName: protos.Name, SetID: protos.ID},
	}
}

// floodExprs: `ct state new meta l4proto @protos update @flood { meta skuid
// limit rate over 500/second burst 1000 packets } drop`.
func floodExprs(protos, flood *nftables.Set) []expr.Any {
	return append(append(newFlowExprs(protos), &expr.Meta{Key: expr.MetaKeySKUID, Register: 1}), overLimitDrop(flood)...)
}

// unitFloodExprs: `ct state new meta l4proto @protos update @flood_unit {
// socket cgroupv2 level 2 limit rate over 500/second burst 1000 packets }
// drop`. A socket whose cgroup is not two levels deep stops the rule.
func unitFloodExprs(protos, unit *nftables.Set) []expr.Any {
	return append(append(newFlowExprs(protos), unitExpr()), overLimitDrop(unit)...)
}

// unitQueueExprs: `ct state new meta l4proto @protos socket cgroupv2 level 2
// queue flags bypass to N`: a flow of a unit within its limit goes to the
// queue here, so the uid's limit never counts it too.
func unitQueueExprs(num uint16, protos *nftables.Set) []expr.Any {
	return append(newFlowExprs(protos), unitExpr(), &expr.Queue{Num: num, Flag: expr.QueueFlagBypass})
}

// unitExpr puts the socket's unit, its cgroup at floodLevel, in register 1.
func unitExpr() expr.Any {
	return &expr.Socket{Key: expr.SocketKeyCgroupv2, Level: floodLevel, Register: 1}
}

// unitLabelExprs: `ct label set socket cgroupv2 level 2`, the unit's id in
// the first 8 bytes of the new flow's conntrack labels and zeros in the
// rest, so the queue reads the unit with the packet (labelCgroup) and
// gives each root service its own lane. Labels set bits and never clear
// them, and a new flow has none before this.
func unitLabelExprs() []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: make([]byte, 16)},
		unitExpr(),
		&expr.Ct{Register: 1, SourceRegister: true, Key: expr.CtKeyLABELS},
	}
}

// overLimitDrop: `update @set { <register 1> limit rate over 500/second
// burst 1000 packets } drop`.
func overLimitDrop(set *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Dynset{SrcRegKey: 1, SetName: set.Name, SetID: set.ID, Operation: unix.NFT_DYNSET_OP_UPDATE,
			Exprs: []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: floodRate, Over: true,
				Unit: expr.LimitTimeSecond, Burst: floodBurst}}},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

// ownExprs: `socket cgroupv2 level L <id> accept`.
func ownExprs(level uint32, id uint64) []expr.Any {
	return []expr.Any{
		&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: level, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint64(id)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// queueExprs: `ct state new meta l4proto @protos queue flags bypass to N`.
func queueExprs(num uint16, protos *nftables.Set) []expr.Any {
	return append(newFlowExprs(protos), &expr.Queue{Num: num, Flag: expr.QueueFlagBypass})
}

// addQueueTable writes the table in the network namespace netns (a file
// descriptor; 0 is zoyyad's own), in one batch: all of it or none.
func addQueueTable(netns int, num uint16, ownLevel uint32, ownID uint64, ts tableState) error {
	c, err := nftConn(netns)
	if err != nil {
		return err
	}
	if err := queueRuleset(c, num, ownLevel, ownID, ts); err != nil {
		return fmt.Errorf("building the nft table inet %s: %w", service.QueueTable, err)
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("adding the nft table inet %s: %w", service.QueueTable, err)
	}
	return nil
}

func nftConn(netns int) (*nftables.Conn, error) {
	var opts []nftables.ConnOption
	if netns != 0 {
		opts = append(opts, nftables.WithNetNSFd(netns))
	}
	c, err := nftables.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("opening nftables: %w", err)
	}
	return c, nil
}
