package linux

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// The table can delay a packet but never drop one: the queue has the bypass
// flag, and no rule has a verdict other than accept.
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
