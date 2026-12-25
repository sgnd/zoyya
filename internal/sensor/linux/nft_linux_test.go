package linux

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// The queue rule has the bypass flag, and the queue and own rules have no
// verdict other than accept: only the flood rule drops.
func TestTheQueueRuleBypassesAndNothingDrops(t *testing.T) {
	q := queueExprs(queueNum, &nftables.Set{Name: "protos"})
	last, ok := q[len(q)-1].(*expr.Queue)
	if !ok || last.Flag&expr.QueueFlagBypass == 0 || last.Num != queueNum {
		t.Fatalf("the queue rule ends with %#v, want a queue with bypass to %d", q[len(q)-1], queueNum)
	}
	for _, rule := range [][]expr.Any{q, unitQueueExprs(queueNum, &nftables.Set{Name: "protos"}), ownExprs(1, 42)} {
		for _, e := range rule {
			if v, ok := e.(*expr.Verdict); ok && v.Kind != expr.VerdictAccept {
				t.Fatalf("a verdict %v in the table", v.Kind)
			}
		}
	}
	own := ownExprs(2, 42)
	if s, ok := own[0].(*expr.Socket); !ok || s.Key != expr.SocketKeyCgroupv2 || s.Level != 2 {
		t.Fatalf("the own rule starts with %#v", own[0])
	}
}

// New flows of one account past its limit are dropped before the queue:
// keyed by the socket's uid, over 500 a second with a burst of 1,000, and
// that drop is the table's only verdict besides accept.
func TestTheFloodRuleDropsOneAccountPastItsLimit(t *testing.T) {
	set := &nftables.Set{Name: "flood", ID: 7}
	r := floodExprs(&nftables.Set{Name: "protos"}, set)
	var (
		uid   bool
		limit *expr.Limit
		drop  bool
	)
	for _, e := range r {
		switch e := e.(type) {
		case *expr.Meta:
			uid = uid || e.Key == expr.MetaKeySKUID
		case *expr.Dynset:
			if e.SetName != "flood" || len(e.Exprs) != 1 {
				t.Fatalf("dynset %#v", e)
			}
			limit, _ = e.Exprs[0].(*expr.Limit)
		case *expr.Verdict:
			drop = e.Kind == expr.VerdictDrop
		}
	}
	if !uid || limit == nil || !drop {
		t.Fatalf("uid %v, limit %#v, drop %v in %#v", uid, limit, drop, r)
	}
	if !limit.Over || limit.Rate != floodRate || limit.Burst != floodBurst || limit.Unit != expr.LimitTimeSecond || limit.Type != expr.LimitTypePkts {
		t.Fatalf("limit %#v", limit)
	}
	if floodRate != 500 || floodBurst != 1000 {
		t.Fatalf("rate %d burst %d, want 500 and 1,000 (design, section 6)", floodRate, floodBurst)
	}
	if _, ok := r[0].(*expr.Ct); !ok {
		t.Fatalf("the rule does not start with the new-flow check: %#v", r[0])
	}
}

// New flows of one unit (a service, a container, a person's user slice)
// past its limit are dropped before the queue, keyed by the socket's
// cgroup two levels below the root, at the same rate and burst as a uid.
func TestTheFloodRuleOfAUnitKeysByItsCgroupTwoLevelsDown(t *testing.T) {
	r := unitFloodExprs(&nftables.Set{Name: "protos"}, &nftables.Set{Name: "flood_unit", ID: 8})
	var (
		sock  *expr.Socket
		limit *expr.Limit
		drop  bool
	)
	for _, e := range r {
		switch e := e.(type) {
		case *expr.Socket:
			sock = e
		case *expr.Meta:
			if e.Key == expr.MetaKeySKUID {
				t.Fatalf("the unit's rule counts by uid: %#v", r)
			}
		case *expr.Dynset:
			if e.SetName != "flood_unit" || len(e.Exprs) != 1 {
				t.Fatalf("dynset %#v", e)
			}
			limit, _ = e.Exprs[0].(*expr.Limit)
		case *expr.Verdict:
			drop = e.Kind == expr.VerdictDrop
		}
	}
	if sock == nil || sock.Key != expr.SocketKeyCgroupv2 || sock.Level != 2 || sock.Register != 1 {
		t.Fatalf("the unit is %#v, want the socket's cgroup at level 2", sock)
	}
	if limit == nil || !limit.Over || limit.Rate != 500 || limit.Burst != 1000 || !drop {
		t.Fatalf("limit %#v, drop %v", limit, drop)
	}
}

// A flow of a unit within its limit is queued by the unit's own queue
// rule, so the uid's limit, which comes after it, never counts it: root's
// services do not share one budget.
func TestAUnitsFlowIsQueuedBeforeTheUIDLimit(t *testing.T) {
	r := unitQueueExprs(queueNum, &nftables.Set{Name: "protos"})
	if _, ok := r[0].(*expr.Ct); !ok {
		t.Fatalf("the rule does not start with the new-flow check: %#v", r[0])
	}
	s, ok := r[len(r)-2].(*expr.Socket)
	if !ok || s.Key != expr.SocketKeyCgroupv2 || s.Level != 2 {
		t.Fatalf("the queue rule of a unit has no unit check before its end: %#v", r)
	}
	if q, ok := r[len(r)-1].(*expr.Queue); !ok || q.Flag&expr.QueueFlagBypass == 0 || q.Num != queueNum {
		t.Fatalf("the rule ends with %#v", r[len(r)-1])
	}
}
