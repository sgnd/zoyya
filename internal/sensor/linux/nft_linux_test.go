package linux

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"

	"github.com/sgnd/zoyya/internal/sensor"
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

// queueCount counts the queue verdicts of rules, by whether they bypass.
func queueCount(rules [][]expr.Any) (bypass, hold int) {
	for _, r := range rules {
		if q, ok := r[len(r)-1].(*expr.Queue); ok {
			if q.Flag&expr.QueueFlagBypass != 0 {
				bypass++
			} else {
				hold++
			}
		}
	}
	return bypass, hold
}

func protosOf() func() *nftables.Set {
	n := 0
	return func() *nftables.Set { n++; return &nftables.Set{Name: fmt.Sprintf("protos%d", n)} }
}

// In an open mode every queue rule bypasses: with no reader, as after a
// crash, flows pass and the fail map follows the mode. In a strict mode
// only the destinations of the allow list bypass; every other new flow
// waits for a reader, so with none (start, restart, upgrade, crash) it is
// dropped. The flood rules come first in both.
func TestAStrictTableHoldsAllButItsAllowListWithNoReader(t *testing.T) {
	unit, flood := &nftables.Set{Name: "flood_unit"}, &nftables.Set{Name: "flood"}
	open := queueRules(queueNum, tableState{}, protosOf(), unit, flood)
	if b, h := queueCount(open); b != 2 || h != 0 {
		t.Fatalf("open: %d bypass and %d holding queue rules, want 2 and 0", b, h)
	}
	r := netip.MustParseAddr("192.0.2.53")
	strict := queueRules(queueNum, tableState{closed: true, localhost: true, resolvers: []netip.Addr{r}}, protosOf(), unit, flood)
	// Per position (unit, uid): loopback v4 and v6, the resolver over TCP and UDP.
	if b, h := queueCount(strict); b != 8 || h != 2 {
		t.Fatalf("strict: %d bypass and %d holding queue rules, want 8 and 2", b, h)
	}
	if b, h := queueCount(queueRules(queueNum, tableState{closed: true}, protosOf(), unit, flood)); b != 0 || h != 2 {
		t.Fatalf("block-all: %d bypass and %d holding queue rules, want 0 and 2", b, h)
	}
	for _, rules := range [][][]expr.Any{open, strict} {
		if _, ok := rules[0][len(rules[0])-1].(*expr.Verdict); !ok {
			t.Fatal("the first rule is not the unit's flood drop")
		}
		for _, rule := range rules {
			if q, ok := rule[len(rule)-1].(*expr.Queue); ok && q.Num != queueNum {
				t.Fatalf("a queue rule to %d", q.Num)
			}
		}
	}
}

// The table is written again when its state changes: the mode's fail
// action, its switches, or the resolvers of allow-dns.
func TestTheTableStateFollowsTheModeAndTheResolvers(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	base := tableFor(sensor.FailState{Closed: true, AllowDNS: true}, []netip.Addr{b, a})
	if base.key() != tableFor(sensor.FailState{Closed: true, AllowDNS: true}, []netip.Addr{a, b}).key() {
		t.Error("the order of the resolvers changes the key")
	}
	for name, other := range map[string]tableState{
		"open":            tableFor(sensor.FailState{}, []netip.Addr{a, b}),
		"allow-localhost": tableFor(sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, []netip.Addr{a, b}),
		"no allow-dns":    tableFor(sensor.FailState{Closed: true}, []netip.Addr{a, b}),
		"resolvers":       tableFor(sensor.FailState{Closed: true, AllowDNS: true}, []netip.Addr{a}),
	} {
		if other.key() == base.key() {
			t.Errorf("%s: same key as the base", name)
		}
	}
	if len(tableFor(sensor.FailState{Closed: true}, []netip.Addr{a}).resolvers) != 0 {
		t.Error("resolvers kept without allow-dns")
	}
}

// When the queue ends, the table of a strict mode stays and holds: always
// after an error (zoyyad still runs), and after a clean stop while the unit
// stays enabled (a restart or an upgrade). A stop that comes with a
// removal or an uninstall (the unit disabled first) and any open mode
// remove it.
func TestTheTableStaysOnlyWhereItHoldsAStrictMode(t *testing.T) {
	strict, open := sensor.FailState{Closed: true}, sensor.FailState{}
	for _, tc := range []struct {
		f                sensor.FailState
		byError, enabled bool
		keep             bool
	}{
		{strict, true, false, true},
		{strict, false, true, true},
		{strict, false, false, false},
		{open, true, true, false},
		{open, false, true, false},
	} {
		asked := false
		enabled := tc.enabled
		if got := keepTable(tc.f, tc.byError, func() bool { asked = true; return enabled }); got != tc.keep {
			t.Errorf("closed %v, by error %v, enabled %v: keep %v, want %v", tc.f.Closed, tc.byError, tc.enabled, got, tc.keep)
		}
		if asked && (!tc.f.Closed || tc.byError) {
			t.Errorf("closed %v, by error %v: systemctl asked though its answer does not decide", tc.f.Closed, tc.byError)
		}
	}
}

// What a queue's end does with the table and the fail map. A strict mode
// keeps the table while it must hold; when the unit is surely disabled (the
// intended way out) it first sets the fail map open, then removes the
// table, so no moment has the table gone and the fail map about to close
// on a stale heartbeat. An open mode just removes the table.
func TestAnEndOpensCleanlyOnlyWhenTheUnitIsDisabled(t *testing.T) {
	strict, open := sensor.FailState{Closed: true}, sensor.FailState{}
	for _, tc := range []struct {
		name             string
		f                sensor.FailState
		byError, enabled bool
		want             endAction
	}{
		{"strict, error", strict, true, false, endKeep},
		{"strict, stop, enabled", strict, false, true, endKeep},
		{"strict, stop, disabled", strict, false, false, endOpenThenRemove},
		{"open, stop", open, false, true, endRemove},
		{"open, error", open, true, true, endRemove},
	} {
		if got := endActionFor(tc.f, tc.byError, func() bool { return tc.enabled }); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// After a failed load, the table follows the mode: it goes for an open mode
// and comes back for a strict one; nothing is done while it matches.
func TestAfterAFailedLoadTheTableFollowsTheMode(t *testing.T) {
	for _, tc := range []struct {
		held   bool
		closed bool
		want   holdStep
	}{
		{true, true, holdNothing},
		{true, false, holdRemove},
		{false, true, holdWrite},
		{false, false, holdNothing},
	} {
		if got := holdStepFor(tc.held, sensor.FailState{Closed: tc.closed}); got != tc.want {
			t.Errorf("held %v, closed %v: %d, want %d", tc.held, tc.closed, got, tc.want)
		}
	}
}

// Each queue rule of a unit writes the unit into the new flow's conntrack
// labels, into a register zeroed first, so the queue can give a root
// service its own lane; the uid's queue rules write none. In every mode.
func TestAUnitsQueueRulesLabelTheFlowWithTheUnit(t *testing.T) {
	for _, ts := range []tableState{{labels: true}, {closed: true, localhost: true, labels: true}} {
		var unitRules, uidRules int
		for _, r := range queueRules(queueNum, ts, protosOf(), &nftables.Set{Name: "flood_unit"}, &nftables.Set{Name: "flood"}) {
			if _, ok := r[len(r)-1].(*expr.Queue); !ok {
				continue
			}
			label := -1
			for i, e := range r {
				if c, ok := e.(*expr.Ct); ok && c.Key == expr.CtKeyLABELS {
					label = i
				}
			}
			_, isUnit := r[len(newFlowExprs(&nftables.Set{}))].(*expr.Socket)
			if !isUnit {
				uidRules++
				if label >= 0 {
					t.Fatalf("a uid's queue rule writes labels: %#v", r)
				}
				continue
			}
			unitRules++
			if label < 2 {
				t.Fatalf("a unit's queue rule writes no labels: %#v", r)
			}
			c := r[label].(*expr.Ct)
			s, okS := r[label-1].(*expr.Socket)
			z, okZ := r[label-2].(*expr.Immediate)
			if !c.SourceRegister || c.Register != 1 || !okS || s.Level != 2 || s.Register != 1 ||
				!okZ || z.Register != 1 || len(z.Data) != 16 {
				t.Fatalf("the labels do not come from the zeroed unit register: %#v", r[label-2:label+1])
			}
		}
		if unitRules == 0 || uidRules == 0 {
			t.Fatalf("%+v: %d unit and %d uid queue rules", ts, unitRules, uidRules)
		}
	}
}

// A table for a kernel without conntrack labels writes none: the queue
// rules load there, and root's services share one lane.
func TestATableWithoutLabelsWritesNone(t *testing.T) {
	for _, ts := range []tableState{{}, {closed: true, localhost: true}} {
		for _, r := range queueRules(queueNum, ts, protosOf(), &nftables.Set{Name: "flood_unit"}, &nftables.Set{Name: "flood"}) {
			for _, e := range r {
				if c, ok := e.(*expr.Ct); ok && c.Key == expr.CtKeyLABELS {
					t.Fatalf("%+v: a rule writes labels: %#v", ts, r)
				}
			}
		}
	}
}

// While block-all waits for its confirmation a running zoyyad drops a flow
// it could not decide, and what the kernel does without zoyyad stays that of
// the mode that comes back: the fail map, the table and the full queue open.
func TestAModeThatWaitsDropsOnlyWhileZoyyadRuns(t *testing.T) {
	waits := sensor.FailState{DropUndecided: true}
	if undecided(waits) != sensor.Drop {
		t.Error("an undecided flow passes while block-all waits")
	}
	if got, want := beatState(7, waits), beatState(7, sensor.FailState{}); got != want {
		t.Errorf("fail map %+v, want the open %+v", got, want)
	}
	if got, want := tableFor(waits, nil).key(), tableFor(sensor.FailState{}, nil).key(); got != want {
		t.Errorf("table %s, want the open %s", got, want)
	}
	if !passesWhenFull(waits) || keepTable(waits, true, func() bool { return true }) {
		t.Error("the kernel's part does not stay open")
	}
}
