//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// The same connection again within FoldWindow is counted on its row, not
// written as a new one, so a flood of connects fills the log slowly; one
// that differs, or comes later, gets a row of its own.
func TestRepeatedConnectionsFoldIntoOneRow(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	s := open(t, o)
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for i := range 1000 {
		s.Observe(conn(t0.Add(time.Duration(i)*time.Millisecond*50), "example.com"))
	}
	other := conn(t0.Add(time.Second), "example.com")
	other.Port = 80
	s.Observe(other)
	s.Observe(conn(t0.Add(FoldWindow+time.Hour), "example.com"))
	waitWritten(t, s, 1002)
	db := raw(t, o.Dir)
	if n := count(t, db, "connections"); n != 3 {
		t.Fatalf("%d rows; want 3: the folded flood, the other port, the later one", n)
	}
	var repeats int
	var first, last string
	if err := db.QueryRow("SELECT repeat_count, seen_at, last_seen_at FROM connections ORDER BY id LIMIT 1").Scan(&repeats, &first, &last); err != nil {
		t.Fatal(err)
	}
	if repeats != 1000 || first != "2026-12-01T09:00:00Z" || last != "2026-12-01T09:00:49Z" {
		t.Fatalf("first row: %d repeats from %s to %s; want 1000 from 09:00:00 to 09:00:49", repeats, first, last)
	}
	if st := s.Stats(); st.Written != 1002 || st.Folded != 999 {
		t.Fatalf("stats %+v; want 1002 written, 999 of them folded", st)
	}
	page, err := s.ConnectionGroups(ctx, ConnectionQuery{}, "program", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Groups) != 1 || page.Groups[0].Count != 1002 {
		t.Fatalf("groups %+v; want one program with 1002 connections", page.Groups)
	}
}

// RunPrune prunes at once with the retention it is given, and a retention
// changed later is the one the next prune uses.
func TestRunPruneUsesTheRetentionInForce(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	s.Observe(conn(t0.Add(-10*24*time.Hour), "ten.example"))
	s.Observe(conn(t0.Add(-2*24*time.Hour), "two.example"))
	waitWritten(t, s, 2)
	db := raw(t, o.Dir)

	retention := 30 * 24 * time.Hour
	prune := func() PruneState {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		before := s.LastPrune().At
		go func() {
			defer close(done)
			s.RunPrune(ctx, time.Hour, func() time.Duration { return retention })
		}()
		deadline := time.Now().Add(10 * time.Second)
		for s.LastPrune().At.Equal(before) {
			if time.Now().After(deadline) {
				t.Fatal("no prune ran")
			}
			time.Sleep(5 * time.Millisecond)
			clk.Set(clk.Now().Add(time.Second))
		}
		cancel()
		<-done
		return s.LastPrune()
	}
	if p := prune(); p.Err != nil || p.Result.Connections != 0 || count(t, db, "connections") != 2 {
		t.Fatalf("prune at 30d %+v; want both rows kept", p)
	}
	retention = 7 * 24 * time.Hour
	if p := prune(); p.Err != nil || p.Result.Connections != 1 || count(t, db, "connections") != 1 {
		t.Fatalf("prune at 7d %+v; want the ten-day row removed", p)
	}
	if s.Retention() != 7*24*time.Hour || s.Stats().Pruned != 1 {
		t.Fatalf("retention %v, stats %+v; want 7d and one row pruned", s.Retention(), s.Stats())
	}
	// A retention the store refuses keeps the one before and is said.
	retention = MaxRetention + time.Hour
	if p := prune(); p.Err == nil || s.Retention() != 7*24*time.Hour {
		t.Fatalf("prune with a retention over the bound %+v; want an error and 7d kept", p)
	}
}

func TestSetRetentionBounds(t *testing.T) {
	s := open(t, options(t))
	for _, d := range []time.Duration{-time.Second, MaxRetention + time.Second} {
		if err := s.SetRetention(d); err == nil {
			t.Errorf("SetRetention(%v) took it", d)
		}
	}
	if err := s.SetRetention(0); err != nil || s.Retention() != DefaultRetention {
		t.Errorf("SetRetention(0): %v, %v; want the default", err, s.Retention())
	}
	if err := s.SetRetention(MaxRetention); err != nil || s.Retention() != MaxRetention {
		t.Errorf("SetRetention(max): %v, %v", err, s.Retention())
	}
}

// One row stamped by a clock set far ahead does not make every row before
// it old: the newest AuditKeepRows rows stay, and the chain still checks.
func TestAFarFutureRowDoesNotEmptyTheAudit(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	o.keepRows = 0 // the default
	s := open(t, o)
	write(t, s, 5)
	clk.Set(t0.Add(10 * 365 * 24 * time.Hour))
	write(t, s, 1)
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 0 || count(t, raw(t, o.Dir), "audit") != 6 {
		t.Fatalf("Prune removed %d audit rows; want 0 of 6", res.Audit)
	}
	if _, err := s.Check(ctx); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// Past AuditKeepRows the old rows go, the newest AuditKeepRows stay, and
// the chain checks after the prune.
func TestPruneKeepsTheNewestAuditRows(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	o.keepRows = 0 // the default
	s := open(t, o)
	write(t, s, AuditKeepRows+5)
	clk.Set(t0.Add(10 * 365 * 24 * time.Hour))
	write(t, s, 1)
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 6 {
		t.Fatalf("Prune removed %d audit rows; want 6", res.Audit)
	}
	// The newest AuditKeepRows rows and the prune row.
	if n := count(t, raw(t, o.Dir), "audit"); n != AuditKeepRows+1 {
		t.Fatalf("audit has %d rows; want %d", n, AuditKeepRows+1)
	}
	if _, err := s.Check(ctx); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// A wall clock that jumps forward while zoyyad runs prunes nothing by time:
// recent connections and audit rows stay, and the prune says it skipped.
func TestAForwardClockJumpPrunesNothing(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	o.Now = clk.Now // the time zoyyad ran stays near 0: the jump is not time passing
	s := open(t, o)
	write(t, s, 3)
	s.Observe(conn(t0, "recent.example"))
	waitWritten(t, s, 1)
	clk.Set(t0.Add(2 * 365 * 24 * time.Hour))
	res, err := s.Prune(ctx)
	if !errors.Is(err, ErrClockWrong) {
		t.Fatalf("Prune = %+v, %v; want ErrClockWrong", res, err)
	}
	db := raw(t, o.Dir)
	if res.Connections != 0 || res.Audit != 0 || count(t, db, "connections") != 1 || count(t, db, "audit") != 3 {
		t.Fatalf("Prune = %+v; want nothing removed", res)
	}
}

// A row stamped more than ClockSlack ahead of the clock is a wrong clock,
// now or then: the prune skips, for both logs.
func TestARowFarAheadOfTheClockSkipsThePrune(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	s.Observe(conn(t0.Add(-60*24*time.Hour), "old.example"))
	s.Observe(conn(t0.Add(3*24*time.Hour), "ahead.example"))
	waitWritten(t, s, 2)
	res, err := s.Prune(ctx)
	if !errors.Is(err, ErrClockWrong) || res.Connections != 0 || count(t, raw(t, o.Dir), "connections") != 2 {
		t.Fatalf("Prune = %+v, %v; want ErrClockWrong and nothing removed", res, err)
	}
}

// Time that really passes still prunes both logs.
func TestANormalPrunePrunesBothLogs(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	write(t, s, 2)
	s.Observe(conn(t0, "old.example"))
	waitWritten(t, s, 1)
	clk.Set(t0.Add(400 * 24 * time.Hour))
	write(t, s, 1)
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Connections != 1 || res.Audit != 2 {
		t.Fatalf("Prune = %+v; want the old connection and two old audit rows gone", res)
	}
	if _, err := s.Check(ctx); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// An audit row written while the clock was days ahead, then the clock set
// back: the prune skips and the audit stays whole.
func TestAnAuditRowFarAheadOfTheClockSkipsThePrune(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	write(t, s, 2)
	clk.Set(t0.Add(800 * 24 * time.Hour))
	write(t, s, 1)
	clk.Set(t0.Add(500 * 24 * time.Hour))
	res, err := s.Prune(ctx)
	if !errors.Is(err, ErrClockWrong) || res.Audit != 0 || count(t, raw(t, o.Dir), "audit") != 3 {
		t.Fatalf("Prune = %+v, %v; want ErrClockWrong and the audit whole", res, err)
	}
}

// RunPrune warns once when it starts to skip for the clock, and once when it
// prunes again.
func TestRunPruneWarnsWhenTheSkipStartsAndEnds(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	o.Now = clk.Now
	var mu sync.Mutex
	var lines []string
	o.Warn = func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() }
	s := open(t, o)
	prune := func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		before := s.LastPrune().At
		go func() { defer close(done); s.RunPrune(ctx, time.Hour, nil) }()
		deadline := time.Now().Add(10 * time.Second)
		for s.LastPrune().At.Equal(before) {
			if time.Now().After(deadline) {
				t.Fatal("no prune ran")
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		<-done
	}
	clk.Set(t0.Add(48 * time.Hour)) // a jump: the skip starts
	prune()
	clk.Set(t0.Add(49 * time.Hour)) // still wrong: no new line
	prune()
	clk.Set(t0) // right again: pruning resumes
	prune()
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 2 || !strings.Contains(lines[0], "skipped, clock looks wrong") || !strings.Contains(lines[1], "resumed") {
		t.Fatalf("warnings %q; want the skip, then the resume", lines)
	}
}
