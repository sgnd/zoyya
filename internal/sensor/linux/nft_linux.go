package linux

import (
	"fmt"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/service"
)

// The table, as `nft list table inet zoyya` shows it:
//
//	set flood {
//		type uid; size 65535; flags dynamic,timeout; timeout 1m;
//	}
//	chain output {
//		type filter hook output priority filter; policy accept;
//		socket cgroupv2 level L <zoyyad's cgroup> accept
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } update @flood { meta skuid limit rate over 500/second burst 1000 packets } drop
//		ct state new meta l4proto { tcp, udp, icmp, ipv6-icmp } queue flags bypass to N
//	}
//
// The chain's policy is accept. The flood rule drops the new flows of one
// account past its limit (design, section 6), in every mode, so one
// account cannot fill the queue for the others; a packet with no socket
// has no uid and passes it. Every other packet is accepted or queued with
// bypass: with no program on the queue, as after a crash, the kernel
// passes it (bypass) and the fail map holds the mode; with the queue full,
// the queue's fail-open flag passes it in silent-allow only, and a strict
// mode drops it (passesWhenFull).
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
	flood := &nftables.Set{Table: t, Name: "flood", KeyType: nftables.TypeUID, Dynamic: true,
		HasTimeout: true, Timeout: floodLife}
	if err := c.AddSet(flood, nil); err != nil {
		return err
	}
	// An anonymous set binds to one rule only, so each rule has its own.
	for _, exprs := range []func(*nftables.Set) []expr.Any{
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

// The per-account limit of new flows before the queue: the start values
// of the design (section 6). An account's entry ends floodLife after its
// last new flow.
const (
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
	return append(newFlowExprs(protos),
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Dynset{SrcRegKey: 1, SetName: flood.Name, SetID: flood.ID, Operation: unix.NFT_DYNSET_OP_UPDATE,
			Exprs: []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: floodRate, Over: true,
				Unit: expr.LimitTimeSecond, Burst: floodBurst}}},
		&expr.Verdict{Kind: expr.VerdictDrop})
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
