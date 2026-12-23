//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// bulk adds a final row of each entry of entryOf(0) to entryOf(n-1), chained as
// Audit chains them, in one transaction and one prepared statement: a test
// of size does not wait for a disk flush per row.
func bulk(t *testing.T, s *Store, n int, entryOf func(int) Entry) {
	t.Helper()
	ctx := context.Background()
	s.amu.Lock()
	defer s.amu.Unlock()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ins, err := tx.PrepareContext(ctx, `INSERT INTO audit (seq, at, ref, who, account, pid, program,
		agent_name, command, args, dry_run, outcome, state_before, state_after, prev, hash)
		VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()
	h := s.head
	for i := range n {
		r, err := entryOf(i).row()
		if err != nil {
			t.Fatal(err)
		}
		r.Seq, r.Prev, r.At = h.Seq+1, h.Hash, s.now()
		r.Hash = chainHash(r.Prev, r.canonical())
		if _, err := ins.ExecContext(ctx, r.Seq, r.At, string(r.Who), r.Account, r.PID, r.Program, r.AgentName,
			r.Command, string(r.Args), r.DryRun, r.Outcome, r.StateBefore, r.StateAfter, r.Prev, r.Hash); err != nil {
			t.Fatal(err)
		}
		h = Head{Seq: r.Seq, Hash: r.Hash}
	}
	if err := setMeta(ctx, tx, metaHead, h); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s.head = h
}

func seqsOf(rows []Row) []int64 {
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.Seq)
	}
	return out
}

// Pages go on below the last row of the page before, and the last page says
// no more.
func TestListPagesBelowARow(t *testing.T) {
	s := open(t, options(t))
	write(t, s, 5)
	ctx := context.Background()
	var got [][]int64
	o := ListOptions{Limit: 2}
	for {
		p, err := s.List(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, seqsOf(p.Rows))
		if !p.More {
			break
		}
		o.Before = p.Rows[len(p.Rows)-1].Seq
	}
	if fmt.Sprint(got) != "[[5 4] [3 2] [1]]" {
		t.Fatalf("pages %v", got)
	}
	if p, err := s.List(ctx, ListOptions{Limit: 5}); err != nil || p.More || len(p.Rows) != 5 {
		t.Fatalf("a limit that fits every row: %v more=%v %v", seqsOf(p.Rows), p.More, err)
	}
}

func TestListRefusesBadOptions(t *testing.T) {
	s := open(t, options(t))
	for name, o := range map[string]ListOptions{
		"a limit over a page": {Limit: MaxList + 1},
		"a negative limit":    {Limit: -1},
		"a negative row":      {Before: -1},
		"an unknown author":   {Who: "root"},
	} {
		if _, err := s.List(context.Background(), o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// A page stops at MaxPageBytes of text, whatever its limit, so a reader
// cannot make zoyyad hold more.
func TestListBoundsAPageByItsText(t *testing.T) {
	s := open(t, options(t))
	ctx := context.Background()
	big := strings.Repeat("x", MaxNote-16)
	const n = 800 // about 7 KiB each: past MaxPageBytes
	bulk(t, s, n, func(i int) Entry {
		args := make([]Arg, 0, 7)
		for j := range 7 {
			args = append(args, Arg{Name: fmt.Sprintf("a%d", j), Value: big})
		}
		return Entry{Who: WhoAgent, Account: "0", Command: "rule create", Args: args, Outcome: "NEEDS_PERSON", PID: int32(i)}
	})
	p, err := s.List(ctx, ListOptions{Limit: MaxList})
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, r := range p.Rows {
		size += r.textBytes()
	}
	if !p.More || len(p.Rows) == n || size > MaxPageBytes+MaxRow+1024 {
		t.Fatalf("%d rows of %d bytes, more=%v; want a page cut near %d bytes", len(p.Rows), size, p.More, MaxPageBytes)
	}
}

// A row whose arguments were replaced by text that is not JSON is named as
// edited: as a raw JSON value it would break the whole answer.
func TestListNamesArgumentsThatAreNotJSON(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 3)
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET args = '{\"a\":' WHERE seq = 2")
	var ce *ChainError
	if _, err := s.List(context.Background(), ListOptions{}); !errors.As(err, &ce) || ce.Seq != 2 {
		t.Fatalf("List = %v; want the chain error of row 2", err)
	}
	wantBreak(t, s, 2)
}

// Readers that list and check while rows are written see whole pages in
// order and a chain that checks.
func TestListAndCheckWhileRowsAreWritten(t *testing.T) {
	s := open(t, options(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		for i := range 200 {
			if _, err := s.Audit(context.Background(), entry(i)); err != nil {
				errs <- err
				return
			}
		}
	}()
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				p, err := s.List(context.Background(), ListOptions{Limit: 50})
				if err != nil {
					errs <- err
					return
				}
				for i := 1; i < len(p.Rows); i++ {
					if p.Rows[i].Seq != p.Rows[i-1].Seq-1 || p.Rows[i-1].Prev != p.Rows[i].Hash {
						errs <- fmt.Errorf("a page out of order: %v", seqsOf(p.Rows))
						return
					}
				}
				if _, err := s.Check(context.Background()); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	wantChecks(t, s, 200)
}

// A large audit (largeRows: 100,000 rows, fewer under the race detector):
// the check walks it, and the list reads it a page at a time, each page
// within its bounds.
func TestListAndCheckOfALargeAudit(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a large audit")
	}
	n := largeRows
	perPage := min(MaxList, n/10)
	s := open(t, options(t))
	bulk(t, s, n, entry)
	ctx := context.Background()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	res, err := s.Check(ctx)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil || res.Rows != int64(n) {
		t.Fatalf("Check = %+v, %v", res, err)
	}
	t.Logf("check of %d rows: %v, %d MiB allocated in all", n, took, (after.TotalAlloc-before.TotalAlloc)>>20)

	start = time.Now()
	got, pages, o := 0, 0, ListOptions{Limit: perPage}
	for {
		p, err := s.List(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Rows) > perPage {
			t.Fatalf("a page of %d rows", len(p.Rows))
		}
		got += len(p.Rows)
		pages++
		if !p.More {
			break
		}
		o.Before = p.Rows[len(p.Rows)-1].Seq
	}
	t.Logf("list of %d rows: %d pages in %v", got, pages, time.Since(start))
	if got != n || pages < n/perPage {
		t.Fatalf("%d rows in %d pages; want %d in at least %d", got, pages, n, n/perPage)
	}
	start = time.Now()
	p, err := s.List(ctx, ListOptions{Account: "502"})
	if err != nil || len(p.Rows) != 0 {
		t.Fatalf("an account with no rows: %v %v", seqsOf(p.Rows), err)
	}
	t.Logf("a list of an account with no rows among %d: %v", n, time.Since(start))
}
