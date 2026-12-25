package linux

import (
	"fmt"
	"net"
	"net/netip"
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
func queueRuleset(c *nftables.Conn, num uint16, ownLevel uint32, ownID uint64) error {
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
	for _, exprs := range []func(*nftables.Set) []expr.Any{
		func(p *nftables.Set) []expr.Any { return unitFloodExprs(p, unit) },
		func(p *nftables.Set) []expr.Any { return unitQueueExprs(num, p) },
		func(p *nftables.Set) []expr.Any { return floodExprs(p, flood) },
		func(p *nftables.Set) []expr.Any { return queueExprs(num, p) },
	} {
		protos := &nftables.Set{Table: t, Anonymous: true, Constant: true, KeyType: nftables.TypeInetProto}
		if err := c.AddSet(protos, []nftables.SetElement{
			{Key: []byte{protoTCP}}, {Key: []byte{protoUDP}}, {Key: []byte{protoICMP}}, {Key: []byte{protoICMPv6}},
		}); err != nil {
			return err
		}
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: exprs(protos)})
	}
	return nil
}

// The limit of new flows of one unit (or of one uid with no unit) before
// the queue: the start values of the design (section 6). An entry ends
// floodLife after its last new flow. floodLevel is the cgroup level of a
// unit: below the root, a slice and then its service, scope or user slice.
const (
	floodLevel = 2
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

// The hold table, which replaces the queue's table when the queue ends by
// an error in a strict mode, until a queue runs again:
//
//	chain output {
//		type filter hook output priority filter; policy accept;
//		socket cgroupv2 level L <zoyyad's cgroup> accept
//		ip daddr 127.0.0.0/8 accept; ip6 daddr ::1 accept          (allow-localhost)
//		ip daddr <resolver> tcp|udp dport 53 accept                (allow-dns, each resolver)
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } drop
//	}
//
// The connect hook runs once per connect, so a connect that passed it
// while zoyyad beat sends its next SYN past the hook; only this table stops
// it. New connects meet the fail map's drop state as well.
func holdRuleset(c *nftables.Conn, ownLevel uint32, ownID uint64, f sensor.FailState, resolvers []netip.Addr) error {
	t := &nftables.Table{Name: service.QueueTable, Family: nftables.TableFamilyINet}
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)
	accept := nftables.ChainPolicyAccept
	ch := c.AddChain(&nftables.Chain{Name: "output", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: ownExprs(ownLevel, ownID)})
	if f.AllowLocalhost {
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: daddrExprs(netip.MustParsePrefix("127.0.0.0/8"), 0)})
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: daddrExprs(netip.MustParsePrefix("::1/128"), 0)})
	}
	if f.AllowDNS {
		for _, r := range resolvers {
			r = r.Unmap()
			for _, proto := range []byte{protoTCP, protoUDP} {
				c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: daddrExprs(netip.PrefixFrom(r, r.BitLen()), proto)})
			}
		}
	}
	protos := &nftables.Set{Table: t, Anonymous: true, Constant: true, KeyType: nftables.TypeInetProto}
	if err := c.AddSet(protos, []nftables.SetElement{
		{Key: []byte{protoTCP}}, {Key: []byte{protoUDP}}, {Key: []byte{protoICMP}}, {Key: []byte{protoICMPv6}},
	}); err != nil {
		return err
	}
	c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: append(newFlowExprs(protos), &expr.Verdict{Kind: expr.VerdictDrop})})
	return nil
}

// daddrExprs: `ip daddr P accept` or `ip6 daddr P accept`; with proto
// (TCP or UDP) also `meta l4proto proto th dport 53`.
func daddrExprs(p netip.Prefix, proto byte) []expr.Any {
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
	exprs := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: uint32(len(addr))},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(addr)), Mask: mask, Xor: make([]byte, len(addr))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: masked},
	}
	if proto != 0 {
		exprs = append(exprs,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(53)})
	}
	return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
}

// holdQueueTable writes the hold table in netns, in one batch.
func holdQueueTable(netns int, ownLevel uint32, ownID uint64, f sensor.FailState, resolvers []netip.Addr) error {
	c, err := nftConn(netns)
	if err != nil {
		return err
	}
	if err := holdRuleset(c, ownLevel, ownID, f, resolvers); err != nil {
		return fmt.Errorf("building the hold table inet %s: %w", service.QueueTable, err)
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("adding the hold table inet %s: %w", service.QueueTable, err)
	}
	return nil
}

// addQueueTable writes the table in the network namespace netns (a file
// descriptor; 0 is zoyyad's own), in one batch: all of it or none.
func addQueueTable(netns int, num uint16, ownLevel uint32, ownID uint64) error {
	c, err := nftConn(netns)
	if err != nil {
		return err
	}
	if err := queueRuleset(c, num, ownLevel, ownID); err != nil {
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
