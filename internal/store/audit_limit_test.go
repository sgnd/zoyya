//go:build linux || darwin

package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// pruneArgs reads the from, to, hash and reason of the newest prune row.
func pruneArgs(t *testing.T, s *Store) map[string]string {
	t.Helper()
	var a string
	if err := s.r.QueryRow("SELECT args FROM audit WHERE who = 'daemon' AND command = ? ORDER BY seq DESC LIMIT 1",
		CommandPrune).Scan(&a); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.Unmarshal([]byte(a), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Over the row limit the oldest audit rows go, also inside the year; the
// prune row names every removed row and says why, and the chain checks.
func TestPruneHoldsTheAuditAtItsRowLimit(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	s := open(t, o)
	writeReads(t, s, 1500)
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 1500 rows: down to nine tenths of the limit with the prune row, so
	// 601 go and 899 stay beside the prune row.
	if res.Audit != 601 {
		t.Fatalf("Prune removed %d audit rows; want 601", res.Audit)
	}
	if n := count(t, raw(t, o.Dir), "audit"); n != 900 {
		t.Fatalf("audit has %d rows; want 900", n)
	}
	a := pruneArgs(t, s)
	if a["from"] != "1" || a["to"] != "601" || a["reason"] != "size" {
		t.Fatalf("prune row = %v; want rows 1 to 601, reason size", a)
	}
	c, err := s.Check(ctx)
	if err != nil {
		t.Fatalf("Check = %v", err)
	}
	if c.From.Seq != 601 || c.Rows != 900 || c.Head.Seq != 1501 {
		t.Fatalf("Check = %+v; want rows 602 to 1501", c)
	}
}

// At the limit, and under it, nothing is removed.
func TestPruneLeavesAnAuditAtItsLimit(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	o.keepRows = 0 // the default: nothing goes by time
	s := open(t, o)
	writeReads(t, s, 1000)
	res, err := s.Prune(ctx)
	if err != nil || res.Audit != 0 {
		t.Fatalf("Prune = %+v, %v; want nothing removed", res, err)
	}
	if n := count(t, raw(t, o.Dir), "audit"); n != 1000 {
		t.Fatalf("audit has %d rows; want 1000", n)
	}
}

// A clock that looks wrong stops the prune by time, never the row limit:
// the audit stays bounded, and the prune still says the clock is wrong.
func TestTheRowLimitHoldsWhenTheClockLooksWrong(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	o.Now = clk.Now // a jump, not time passing
	o.MaxAuditRows = 1000
	s := open(t, o)
	writeReads(t, s, 1200)
	clk.Set(t0.Add(2 * 365 * 24 * time.Hour))
	res, err := s.Prune(ctx)
	if !errors.Is(err, ErrClockWrong) {
		t.Fatalf("Prune = %+v, %v; want ErrClockWrong", res, err)
	}
	if res.Audit != 301 || count(t, raw(t, o.Dir), "audit") != 900 {
		t.Fatalf("Prune removed %d audit rows; want 301, 900 left", res.Audit)
	}
	if _, err := s.Check(ctx); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// Repeated prunes at the limit keep one chain that checks: each start is
// named by the newest prune row.
func TestTheChainChecksAcrossManySizePrunes(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	o.keepRows = 0
	s := open(t, o)
	for range 5 {
		writeReads(t, s, 400)
		if _, err := s.Prune(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Check(ctx); err != nil {
			t.Fatalf("Check = %v", err)
		}
		if n := count(t, raw(t, o.Dir), "audit"); n > 1000 {
			t.Fatalf("audit has %d rows; want at most 1000", n)
		}
	}
}

// Check reads in pages: a chain of many pages checks, and an edit on a
// later page is still found at its row.
func TestCheckReadsInPages(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.checkPage = 100
	s := open(t, o)
	write(t, s, 1050)
	c, err := s.Check(ctx)
	if err != nil || c.Rows != 1050 || c.Head.Seq != 1050 {
		t.Fatalf("Check = %+v, %v; want 1050 rows", c, err)
	}
	do(t, raw(t, o.Dir), "DROP TRIGGER audit_rows_stay")
	do(t, raw(t, o.Dir), "UPDATE audit SET program = 'x' WHERE seq = 777")
	var ce *ChainError
	if _, err := s.Check(ctx); !errors.As(err, &ce) || ce.Seq != 777 {
		t.Fatalf("Check = %v; want the chain broken at row 777", err)
	}
}

// A row added at the end without the head is still found when the walk
// ends on a page boundary.
func TestPagedCheckFindsARowAddedAtTheEnd(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.checkPage = 100
	s := open(t, o)
	write(t, s, 200)
	db := raw(t, o.Dir)
	do(t, db, `INSERT INTO audit (seq, at, who, account, pid, program, agent_name, command, args, dry_run,
		outcome, state_before, state_after, prev, hash)
		SELECT seq + 1, at, who, account, pid, program, agent_name, command, args, dry_run, outcome,
		state_before, state_after, hash, hash FROM audit WHERE seq = 200`)
	var ce *ChainError
	if _, err := s.Check(ctx); !errors.As(err, &ce) || ce.Seq != 201 {
		t.Fatalf("Check = %v; want the chain broken at row 201", err)
	}
}

// Rows written and a prune made while a paged check runs never make the
// chain look broken.
func TestPagedCheckWhileRowsAreWrittenAndPruned(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.checkPage = 100
	o.MaxAuditRows = 1000
	o.keepRows = 0
	pages := 0
	var s *Store
	o.betweenPages = func() {
		pages++
		if pages == 3 {
			writeReads(t, s, 300)
			if _, err := s.Prune(ctx); err != nil {
				t.Error(err)
			}
		}
	}
	s = open(t, o)
	writeReads(t, s, 1000)
	c, err := s.Check(ctx)
	if err != nil {
		t.Fatalf("Check = %v", err)
	}
	// 1300 rows go down to 900 with the prune row, row 1301.
	if c.Rows != 900 || c.Head.Seq != 1301 {
		t.Fatalf("Check = %+v; want 900 rows to row 1301", c)
	}
}

// A chain at the real row limit, and one of 525,000 rows (a year of an
// agent reading without pause, before the limit), check well inside the
// handler's 10 s; a prune then brings the long one back under the limit.
func TestCheckAtTheRowLimitIsFast(t *testing.T) {
	if testing.Short() || !checkTimed {
		t.Skip("writes 525,000 rows and measures time: not in -short, not under the race detector")
	}
	ctx := context.Background()
	o := options(t)
	o.keepRows = 0
	s := open(t, o)
	timed := func(want int64) {
		t.Helper()
		start := time.Now()
		c, err := s.Check(ctx)
		took := time.Since(start)
		if err != nil || c.Rows != want {
			t.Fatalf("Check = %+v, %v; want %d rows", c, err, want)
		}
		t.Logf("audit check of %d rows took %v", c.Rows, took)
		if took > 5*time.Second {
			t.Fatalf("audit check took %v; want under 5 s, half the handler timeout", took)
		}
	}
	fill(t, s, AuditMaxRows)
	if res, err := s.Prune(ctx); err != nil || res.Audit != 0 {
		t.Fatalf("Prune at the limit = %+v, %v; want nothing removed", res, err)
	}
	timed(AuditMaxRows)
	fill(t, s, 525000-AuditMaxRows)
	timed(525000)
	res, err := s.Prune(ctx)
	if err != nil || res.Audit != 525000+1-s.auditAfterSize() {
		t.Fatalf("Prune = %+v, %v; want down to %d rows", res, err, s.auditAfterSize())
	}
	timed(s.auditAfterSize())
}

// readEntry is a read row of an AI agent, as zoyyad writes one.
func readEntry() Entry {
	return Entry{Who: WhoAgent, Account: "1000", PID: 7, AgentName: "claude", Command: "connection list",
		Args: []Arg{{Name: "accounts", Value: "own"}}, Outcome: OutcomeOK}
}

func writeReads(t *testing.T, s *Store, n int) {
	t.Helper()
	for range n {
		if _, err := s.Audit(context.Background(), readEntry()); err != nil {
			t.Fatal(err)
		}
	}
}

// A flood of read rows from an account without rights never pushes out a
// change row inside the year: the size prune stops before it, the audit
// says it is full, and the chain checks.
func TestAReadFloodDoesNotPruneAChangeRow(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	o.keepRows = 0
	s := open(t, o)
	writeReads(t, s, 300)
	write(t, s, 1) // row 301: a change row
	writeReads(t, s, 1500)
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 300 || !res.AuditFull || !s.AuditFull() {
		t.Fatalf("Prune = %+v, full %v; want the 300 reads before the change row gone and the audit full", res, s.AuditFull())
	}
	var n int
	if err := s.r.QueryRow("SELECT count(*) FROM audit WHERE seq = 301").Scan(&n); err != nil || n != 1 {
		t.Fatalf("change row 301: %d, %v; want it kept", n, err)
	}
	if _, err := s.Check(ctx); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// A change row older than the year goes for size like any row, and the
// audit is then not full.
func TestAChangeRowPastTheYearGoesForSize(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	o.MaxAuditRows = 1000
	o.keepRows = 0
	s := open(t, o)
	write(t, s, 1)
	clk.Set(t0.Add(AuditKeep + 48*time.Hour))
	if _, err := s.Prune(ctx); err != nil { // the year: the change row goes by time
		t.Fatal(err)
	}
	writeReads(t, s, 1500)
	res, err := s.Prune(ctx)
	if err != nil || res.AuditFull || s.AuditFull() {
		t.Fatalf("Prune = %+v, %v; want a size prune and the audit not full", res, err)
	}
	if n := count(t, raw(t, o.Dir), "audit"); n != 900 {
		t.Fatalf("audit has %d rows; want 900", n)
	}
}

// While the audit is full, an account with more read rows than its share
// of the limit is read-heavy; another account is not.
func TestReadHeavyNamesTheFloodingAccount(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	o.keepRows = 0
	s := open(t, o)
	write(t, s, 1)         // a change row inside the year
	writeReads(t, s, 1100) // account 1000
	other := readEntry()
	other.Account = "1001"
	for range 10 {
		if _, err := s.Audit(ctx, other); err != nil {
			t.Fatal(err)
		}
	}
	if s.ReadHeavy("1000") {
		t.Fatal("read-heavy before a prune")
	}
	if _, err := s.Prune(ctx); err != nil || !s.AuditFull() {
		t.Fatalf("Prune: %v; want the audit full", err)
	}
	if !s.ReadHeavy("1000") || s.ReadHeavy("1001") {
		t.Fatalf("read-heavy 1000 %v, 1001 %v; want only 1000", s.ReadHeavy("1000"), s.ReadHeavy("1001"))
	}
}

// The time of the last size prune stays for doctor.
func TestTheLastSizePruneIsKept(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	o.MaxAuditRows = 1000
	s := open(t, o)
	if !s.LastSizePrune().IsZero() {
		t.Fatal("a size prune before any")
	}
	writeReads(t, s, 1100)
	if _, err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if s.LastSizePrune().IsZero() {
		t.Fatal("no time of the size prune")
	}
}

// The row limit takes 0 for the default and refuses less than 1000.
func TestMaxAuditRowsBounds(t *testing.T) {
	for _, n := range []int64{-1, 999} {
		o := options(t)
		o.MaxAuditRows = n
		if _, err := Open(context.Background(), o); err == nil {
			t.Errorf("MaxAuditRows %d was taken", n)
		}
	}
}

// checkTimed: the race detector sets it false (race_test.go).
var checkTimed = true

// fill writes n rows through the store's own chain code, in large
// transactions, so a fixture at the limit takes seconds, not minutes.
func fill(t *testing.T, s *Store, n int) {
	t.Helper()
	ctx := context.Background()
	s.amu.Lock()
	defer s.amu.Unlock()
	for done := 0; done < n; {
		tx, err := s.w.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 10000 && done < n; i++ {
			r, err := readEntry().row()
			if err != nil {
				t.Fatal(err)
			}
			h, err := s.insertRow(ctx, tx, r)
			if err != nil {
				t.Fatal(err)
			}
			s.head = h
			done++
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

// The audit retention the README states: a year whatever the retention
// setting, up to 200,000 rows, and a prune for size leaves 180,000.
func TestTheAuditRetentionDefaults(t *testing.T) {
	o, err := Options{Dir: t.TempDir(), Owner: me()}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{opts: o}
	if o.AuditKeep != 365*24*time.Hour || o.MaxAuditRows != 200000 || s.auditAfterSize() != 180000 {
		t.Fatalf("audit keep %v, rows %d, after a size prune %d; want a year, 200000, 180000",
			o.AuditKeep, o.MaxAuditRows, s.auditAfterSize())
	}
}
