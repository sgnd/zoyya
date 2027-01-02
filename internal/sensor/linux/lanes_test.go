package linux

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/sensor"
)

func pushN(t *testing.T, l *lanes, acct uint64, n int) {
	t.Helper()
	for i := range n {
		if got := l.push(job{id: uint32(i), acct: acct}); got != pushed {
			t.Fatalf("push %d of account %d: %v", i, acct, got)
		}
	}
}

// One account holds at most its share of the backlog: past it, its new
// flows are refused (and the queue drops them), while another account's
// still go in.
func TestAnAccountPastItsShareIsRefused(t *testing.T) {
	l := newLanes()
	pushN(t, l, 1000, laneShare)
	if got := l.push(job{acct: 1000}); got != overShare {
		t.Fatalf("past the share: %v, want over share", got)
	}
	if got := l.push(job{acct: 0}); got != pushed {
		t.Fatalf("another account: %v", got)
	}
}

// Workers take the accounts in turn, so a flood of one account does not
// make another wait behind it.
func TestWorkersTakeTheAccountsInTurn(t *testing.T) {
	l := newLanes()
	pushN(t, l, 1000, 10)
	pushN(t, l, 0, 1)
	var got []uint64
	for range 3 {
		j, ok := l.pop()
		if !ok {
			t.Fatal("no job")
		}
		got = append(got, j.acct)
	}
	if got[0] != 1000 || got[1] != 0 || got[2] != 1000 {
		t.Fatalf("order %v, want the second account second", got)
	}
}

// A job records how many of its account's flows were ahead of it, so a
// late flow is put down to its own account's flood.
func TestAJobKnowsWhatWasAheadOfIt(t *testing.T) {
	l := newLanes()
	pushN(t, l, 1000, 5)
	l.push(job{id: 99, acct: 1000})
	l.push(job{id: 7, acct: 0})
	for {
		j, ok := l.pop()
		if !ok {
			t.Fatal("job not found")
		}
		if j.id == 99 && j.ahead != 5 {
			t.Fatalf("ahead %d, want 5", j.ahead)
		}
		if j.id == 7 {
			if j.ahead != 0 {
				t.Fatalf("other account ahead %d", j.ahead)
			}
			return
		}
	}
}

// A closed queue takes nothing more, hands out what it holds, then ends.
func TestClosedLanesDrainThenEnd(t *testing.T) {
	l := newLanes()
	pushN(t, l, 1, 2)
	l.close()
	if got := l.push(job{acct: 1}); got != closedLanes {
		t.Fatalf("push after close: %v", got)
	}
	for range 2 {
		if _, ok := l.pop(); !ok {
			t.Fatal("a held job was lost")
		}
	}
	if _, ok := l.pop(); ok {
		t.Fatal("pop after the drain")
	}
}

// The whole backlog full (many accounts each within its share) refuses
// as full, which the queue passes: the share keeps one account from
// getting there alone.
func TestFullLanes(t *testing.T) {
	l := newLanes()
	for a := range queueBacklog / laneShare {
		pushN(t, l, uint64(a), laneShare)
	}
	if got := l.push(job{acct: 9999}); got != fullLanes {
		t.Fatalf("full: %v", got)
	}
}

// A late flow is dropped when its own account had a flood ahead of it,
// passed otherwise.
func TestLateFlowsOfAFloodingAccountDrop(t *testing.T) {
	if !lateDrops(job{ahead: laneLate}) || lateDrops(job{ahead: laneLate - 1}) {
		t.Fatal("late rule")
	}
}

// A packet the lanes cannot hold: past its account's share it is dropped
// in every mode; with the whole backlog full, or while the queue stops, it
// gets the fail action of the mode, so a strict mode drops it too and a
// flood cannot push a flow past the queue.
func TestAPacketTheLanesCannotHoldGetsTheFailAction(t *testing.T) {
	closed, open := sensor.FailState{Closed: true}, sensor.FailState{}
	waits := sensor.FailState{DropUndecided: true} // block-all before its confirmation
	for _, tt := range []struct {
		r    pushResult
		f    sensor.FailState
		want sensor.Verdict
	}{
		{overShare, open, sensor.Drop}, {overShare, closed, sensor.Drop},
		{fullLanes, open, sensor.Accept}, {fullLanes, closed, sensor.Drop},
		{closedLanes, open, sensor.Accept}, {closedLanes, closed, sensor.Drop},
		{overShare, waits, sensor.Drop}, {fullLanes, waits, sensor.Drop}, {closedLanes, waits, sensor.Accept},
	} {
		if got := overflowVerdict(tt.r, tt.f); got != tt.want {
			t.Errorf("%v, %+v: %v, want %v", tt.r, tt.f, got, tt.want)
		}
	}
	// One account alone never fills the backlog: its share is far below it.
	l := newLanes()
	for i := range queueBacklog {
		if r := l.push(job{id: uint32(i), acct: 1000}); r == fullLanes {
			t.Fatalf("one account filled the backlog at packet %d", i)
		}
	}
}

// testAccounts is a table where alice (uid 1000) owns the subordinate uids
// 100000 to 165535.
func testAccounts(t *testing.T) *account.Table {
	t.Helper()
	dir := t.TempDir()
	passwd, subuid := filepath.Join(dir, "passwd"), filepath.Join(dir, "subuid")
	if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subuid, []byte("alice:100000:65536\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return account.NewTable(passwd, subuid)
}

// One person holding many uids has one lane: their 20 subordinate uids
// together hold one share, so they cannot fill the backlog for the
// others, and another account still gets in.
func TestOnePersonsUIDsShareOneLane(t *testing.T) {
	acc, now := testAccounts(t), time.Now()
	l := newLanes()
	for i := range laneShare {
		uid := uint32(100000 + i%20)
		if got := l.push(job{id: uint32(i), acct: laneOf(acc, uid, now)}); got != pushed {
			t.Fatalf("push %d of uid %d: %v", i, uid, got)
		}
	}
	for _, uid := range []uint32{1000, 100000, 100019, 165535} {
		if got := l.push(job{acct: laneOf(acc, uid, now)}); got != overShare {
			t.Fatalf("uid %d past the person's share: %v, want over share", uid, got)
		}
	}
	for _, uid := range []uint32{0, 1001, 99999, 165536} {
		if got := l.push(job{acct: laneOf(acc, uid, now)}); got != pushed {
			t.Fatalf("uid %d of another account: %v", uid, got)
		}
	}
}

// A packet with no socket uid has a lane of its own, apart from every
// account, also from a range whose owner has no login.
func TestNoUIDIsNoAccountsLane(t *testing.T) {
	if laneOf(nil, 0, time.Now()) == noUID || noUID <= uint64(account.ID(1)<<32|0xffffffff) {
		t.Fatalf("noUID %#x meets an account", noUID)
	}
}
