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
	for _, rule := range [][]expr.Any{q, ownExprs(1, 42)} {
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
