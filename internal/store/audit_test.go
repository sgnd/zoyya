//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/out"
)

// wantBreak asserts that Check names row seq as the first that does not
// check.
func wantBreak(t *testing.T, s *Store, seq int64) {
	t.Helper()
	res, err := s.Check(context.Background())
	var ce *ChainError
	if !errors.As(err, &ce) || !errors.Is(err, ErrChainBroken) {
		t.Fatalf("Check = %+v, %v; want a ChainError", res, err)
	}
	if ce.Seq != seq {
		t.Fatalf("Check names row %d (%s); want %d", ce.Seq, ce.Why, seq)
	}
}

func wantChecks(t *testing.T, s *Store, rows int64) CheckResult {
	t.Helper()
	res, err := s.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Rows != rows {
		t.Fatalf("Check counted %d rows; want %d", res.Rows, rows)
	}
	return res
}

func TestChainChecksWhenNothingWasTouched(t *testing.T) {
	s := open(t, options(t))
	wantChecks(t, s, 0)
	write(t, s, 5)
	res := wantChecks(t, s, 5)
	if res.Head.Seq != 5 || res.From.Seq != 0 {
		t.Fatalf("result %+v", res)
	}
}

func TestChainDetectsAnEditedRow(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay") // what someone with the file can do
	do(t, db, "UPDATE audit SET outcome = 'ok' WHERE seq = 3")
	wantBreak(t, s, 3)
}

// A forger who also writes the right hash for the row they changed is
// caught at the next row.
func TestChainDetectsAnEditedRowWithItsHashRedone(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	rows, err := rowsOf(s.List(context.Background(), ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	r := rows[len(rows)-3] // seq 3
	r.Outcome = OutcomeOK
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET outcome = ?, hash = ? WHERE seq = 3", r.Outcome, chainHash(r.Prev, r.canonical()))
	wantBreak(t, s, 4)
}

func TestChainDetectsADeletedRow(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	do(t, raw(t, o.Dir), "DELETE FROM audit WHERE seq = 3")
	wantBreak(t, s, 3)
}

func TestChainDetectsReorderedRows(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET seq = 1000 WHERE seq = 2")
	do(t, db, "UPDATE audit SET seq = 2 WHERE seq = 3")
	do(t, db, "UPDATE audit SET seq = 3 WHERE seq = 1000")
	wantBreak(t, s, 2)
}

// A row put in the middle, with a correct hash of its own and the rows
// after it moved up, is caught at the first moved row.
func TestChainDetectsAnInsertedRow(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	rows, err := rowsOf(s.List(context.Background(), ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	two := rows[len(rows)-2]
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	for seq := 5; seq >= 3; seq-- {
		do(t, db, "UPDATE audit SET seq = seq + 1 WHERE seq = ?", seq)
	}
	forged := Row{Seq: 3, At: two.At, Who: WhoPerson, Account: "0", Command: "rule create",
		Args: []byte(`{"action":"allow","program":"evil"}`), Outcome: OutcomeOK, Prev: two.Hash}
	forged.Hash = chainHash(forged.Prev, forged.canonical())
	do(t, db, `INSERT INTO audit (seq, at, who, account, pid, program, agent_name, command, args,
		dry_run, outcome, state_before, state_after, prev, hash) VALUES (3, ?, 'person', '0', 0, '', '',
		'rule create', ?, 0, 'ok', '', '', ?, ?)`, forged.At, string(forged.Args), forged.Prev, forged.Hash)
	var head string
	if err := db.QueryRow("SELECT hash FROM audit WHERE seq = 6").Scan(&head); err != nil {
		t.Fatal(err)
	}
	do(t, db, "UPDATE meta SET value = ? WHERE key = 'audit_head'", "6 "+head)
	wantBreak(t, s, 4)
}

func TestChainDetectsARowAddedAtTheEnd(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 3)
	do(t, raw(t, o.Dir), `INSERT INTO audit (seq, at, who, command, outcome, prev, hash)
		VALUES (4, '2026-12-14T10:00:00Z', 'person', 'rule create', 'ok', 'x', 'y')`)
	wantBreak(t, s, 4)
}

// A cut tail shows in Check, and a store is not opened on it: writing on
// would move the head over the cut.
func TestChainDetectsACutTail(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	do(t, raw(t, o.Dir), "DELETE FROM audit WHERE seq >= 4")
	wantBreak(t, s, 4)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), o); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("Open on a cut tail: %v; want ErrChainBroken", err)
	}
}

// At start the error names the first row that does not fit the head in
// meta, as Check does: the first row cut off, the first row added past the
// head, or the last row when its hash is not the head's.
func TestOpenNamesTheFirstRowThatDoesNotFit(t *testing.T) {
	for name, c := range map[string]struct {
		rows  int
		spoil []string
		want  int64
	}{
		"rows cut from the end": {5, []string{"DELETE FROM audit WHERE seq >= 4"}, 4},
		"a row added at the end": {3, []string{`INSERT INTO audit (seq, at, who, command, outcome, prev, hash)
			VALUES (4, '2026-12-14T10:00:00Z', 'person', 'rule create', 'ok', 'x', 'y')`}, 4},
		"the last row's hash changed": {3, []string{"DROP TRIGGER audit_rows_stay",
			"UPDATE audit SET hash = 'x' WHERE seq = 3"}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			s := open(t, o)
			write(t, s, c.rows)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			db := raw(t, o.Dir)
			for _, q := range c.spoil {
				do(t, db, q)
			}
			_, err := Open(context.Background(), o)
			var ce *ChainError
			if !errors.As(err, &ce) {
				t.Fatalf("Open = %v; want a ChainError", err)
			}
			if ce.Seq != c.want {
				t.Fatalf("Open names row %d (%s); want %d", ce.Seq, ce.Why, c.want)
			}
		})
	}
}

func TestAnchorGetsEveryHeadInOrder(t *testing.T) {
	o := options(t)
	a := &anchors{}
	o.Anchor = a
	s := open(t, o)
	write(t, s, 3)
	res := wantChecks(t, s, 3)
	if len(a.heads) != 3 || a.heads[2] != res.Head {
		t.Fatalf("anchored %+v; want 3 heads ending in %+v", a.heads, res.Head)
	}
	for i, h := range a.heads {
		if h.Seq != int64(i+1) {
			t.Fatalf("anchor %d is row %d", i, h.Seq)
		}
	}
}

type anchors struct {
	mu    sync.Mutex
	heads []Head
}

func (a *anchors) Anchor(h Head) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.heads = append(a.heads, h)
}

func TestChangeRecordsBeforeItApplies(t *testing.T) {
	s := open(t, options(t))
	ctx := context.Background()
	e := Entry{Who: WhoPerson, Account: "0", Command: "rule create",
		Args: []Arg{{Name: "program", Value: "Spotify"}}, StateBefore: "before"}
	var during []Row
	err := s.Change(ctx, e, func(ctx context.Context) (string, error) {
		var err error
		during, err = rowsOf(s.List(ctx, ListOptions{}))
		return "after", err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(during) != 1 || during[0].Outcome != OutcomePending {
		t.Fatalf("rows while applying: %+v; want one pending row", during)
	}
	rows, err := rowsOf(s.List(ctx, ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Ref != 1 || rows[0].Outcome != OutcomeOK || rows[0].StateAfter != "after" ||
		rows[0].StateBefore != "before" || rows[0].Command != "rule create" {
		t.Fatalf("rows %+v; want the change and its ok mark", rows)
	}

	stop := out.Errf(out.RuleInvalid, "", "bad rule")
	err = s.Change(ctx, e, func(context.Context) (string, error) { return "", stop })
	if !errors.Is(err, stop) {
		t.Fatalf("Change = %v; want the apply error", err)
	}
	rows, _ = rowsOf(s.List(ctx, ListOptions{Limit: 1}))
	if rows[0].Ref != 3 || rows[0].Outcome != "RULE_INVALID" {
		t.Fatalf("mark %+v; want RULE_INVALID for row 3", rows[0])
	}
	wantChecks(t, s, 4)
}

func TestMarksAreSingleUse(t *testing.T) {
	s := open(t, options(t))
	ctx := context.Background()
	seq, err := s.Audit(ctx, Entry{Who: WhoPerson, Command: "rule create"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(ctx, seq, "h"); err != nil {
		t.Fatal(err)
	}
	final, err := s.Audit(ctx, entry(0))
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"twice":       s.Commit(ctx, seq, "h"),
		"abort after": s.Abort(ctx, seq, "RULE_INVALID"),
		"a final row": s.Commit(ctx, final, "h"),
		"no such row": s.Commit(ctx, 999, "h"),
		"a mark":      s.Commit(ctx, seq+1, "h"),
	} {
		if !errors.Is(err, ErrNotPending) {
			t.Errorf("%s: %v; want ErrNotPending", name, err)
		}
	}
	if err := s.Abort(ctx, seq, OutcomeOK); err == nil {
		t.Error("Abort with ok was taken")
	}
	wantChecks(t, s, 3)
}

// With the disk full the audit row is refused, nothing is applied, and the
// chain stays as it was.
func TestAuditIsRefusedWhenTheLogCannotBeWritten(t *testing.T) {
	s := open(t, options(t))
	ctx := context.Background()
	write(t, s, 2)
	var pages int64
	if err := s.w.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec(fmt.Sprintf("PRAGMA max_page_count = %d", pages)); err != nil {
		t.Fatal(err)
	}
	big := entry(0)
	big.Args = []Arg{{Name: "note", Value: strings.Repeat("n", MaxNote)}}
	var err error
	written := int64(2)
	for range 100 {
		if _, err = s.Audit(ctx, big); err != nil {
			break
		}
		written++
	}
	if !errors.Is(err, ErrLogFailed) {
		t.Fatalf("Audit on a full disk: %v; want ErrLogFailed", err)
	}
	applied := false
	big.Outcome = ""
	err = s.Change(ctx, big, func(context.Context) (string, error) { applied = true; return "", nil })
	if !errors.Is(err, ErrLogFailed) || applied {
		t.Fatalf("Change on a full disk: %v, applied %v; want ErrLogFailed and nothing applied", err, applied)
	}
	wantChecks(t, s, written)
}

// A database that another process holds locked fails closed for changes:
// the audit row waits the busy timeout, then the change is refused and not
// applied. Reads go on meanwhile: the list and the check answer.
func TestALockedDatabaseRefusesChangesAndStillAnswersReads(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	s := open(t, o)
	write(t, s, 2)
	c, err := raw(t, o.Dir).Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	applied := false
	err = s.Change(ctx, Entry{Who: WhoPerson, Command: "rule create"},
		func(context.Context) (string, error) { applied = true; return "", nil })
	if !errors.Is(err, ErrLogFailed) || applied {
		t.Fatalf("Change = %v, applied %v; want ErrLogFailed and nothing applied", err, applied)
	}
	if rows, err := rowsOf(s.List(ctx, ListOptions{})); err != nil || len(rows) != 2 {
		t.Fatalf("List while locked: %d rows, %v; want 2", len(rows), err)
	}
	wantChecks(t, s, 2)
	if _, err := c.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := s.Change(ctx, Entry{Who: WhoPerson, Command: "rule create"},
		func(context.Context) (string, error) { return "after", nil }); err != nil {
		t.Fatal(err)
	}
	wantChecks(t, s, 4)
}

func TestAuditIsRefusedWhenAStepOfTheWriteFails(t *testing.T) {
	for _, step := range []string{"insert", "head", "commit"} {
		t.Run(step, func(t *testing.T) {
			o := options(t)
			fail := false
			o.fault = func(s string) error {
				if fail && s == step {
					return errors.New("disk error")
				}
				return nil
			}
			s := open(t, o)
			write(t, s, 2)
			fail = true
			applied := false
			err := s.Change(context.Background(), Entry{Who: WhoPerson, Command: "rule create"},
				func(context.Context) (string, error) { applied = true; return "", nil })
			if !errors.Is(err, ErrLogFailed) || applied {
				t.Fatalf("Change = %v, applied %v; want ErrLogFailed and nothing applied", err, applied)
			}
			fail = false
			write(t, s, 1)
			wantChecks(t, s, 3)
		})
	}
}

func TestConcurrentWritersKeepOneValidChain(t *testing.T) {
	s := open(t, options(t))
	const writers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				e := Entry{Who: WhoPerson, Account: "0", Command: "rule create",
					Args: []Arg{{Name: "n", Value: fmt.Sprint(w, i)}}}
				if err := s.Change(context.Background(), e, func(context.Context) (string, error) {
					s.Observe(conn(s.opts.Now(), "example.com"))
					return "h", nil
				}); err != nil {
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
	wantChecks(t, s, writers*each*2)
}

// The files as a crash leaves them in the middle of an audit write: the
// copy opens, its chain checks, and the row being written is not in it.
func TestReopenAfterACrashMidWriteVerifies(t *testing.T) {
	o := options(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	block := false
	o.fault = func(step string) error {
		if block && step == "commit" {
			once.Do(func() { close(entered) })
			<-release
		}
		return nil
	}
	s := open(t, o)
	write(t, s, 4)
	block = true
	done := make(chan error, 1)
	go func() {
		_, err := s.Audit(context.Background(), entry(9))
		done <- err
	}()
	<-entered
	crashed := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(crashed, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileName, FileName + "-wal"} {
		copyFile(t, filepath.Join(o.Dir, name), filepath.Join(crashed, name))
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	c := open(t, Options{Dir: crashed, Owner: me()})
	wantChecks(t, c, 4)
	write(t, c, 1)
	wantChecks(t, c, 5)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, in); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEntriesAreChecked(t *testing.T) {
	s := open(t, options(t))
	ctx := context.Background()
	for name, e := range map[string]Entry{
		"unknown author":   {Who: "root", Command: "rule create"},
		"no command":       {Who: WhoPerson},
		"bad outcome":      {Who: WhoPerson, Command: "rule create", Outcome: "ok\nforged"},
		"argument twice":   {Who: WhoPerson, Command: "x", Args: []Arg{{Name: "a"}, {Name: "a"}}},
		"argument unnamed": {Who: WhoPerson, Command: "x", Args: []Arg{{Value: "v"}}},
		"arguments too large": {Who: WhoPerson, Command: "x", Args: func() []Arg {
			var a []Arg
			for i := range 10 {
				a = append(a, Arg{Name: fmt.Sprint("n", i), Value: strings.Repeat("v", MaxNote)})
			}
			return a
		}()},
	} {
		if _, err := s.Audit(ctx, e); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	wantChecks(t, s, 0)
}

// The hash covers every column: an edit of any one of them, with the rest
// of the file left as it was, is caught at that row. The columns come from
// the schema, so a column added later and left out of the hash fails here.
// seq has its own tests (a moved or removed row); hash is what is checked.
func TestChainCoversEveryColumn(t *testing.T) {
	edits := map[string]any{
		"at":           "2000-01-01T00:00:00Z",
		"ref":          1,
		"who":          "person",
		"account":      "0",
		"pid":          999,
		"program":      "/bin/other",
		"agent_name":   "other",
		"command":      "rule remove",
		"args":         `{"action":"deny"}`,
		"dry_run":      1,
		"outcome":      "ok",
		"state_before": "other",
		"state_after":  "other",
		"prev":         strings.Repeat("1", 64),
	}
	o := options(t)
	open(t, o)
	rows, err := raw(t, o.Dir).Query("SELECT name FROM pragma_table_info('audit')")
	if err != nil {
		t.Fatal(err)
	}
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		if c != "seq" && c != "hash" {
			cols = append(cols, c)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cols) != len(edits) {
		t.Fatalf("the audit table has the columns %v; the edits name %d", cols, len(edits))
	}
	for _, col := range cols {
		value, ok := edits[col]
		if !ok {
			t.Fatalf("column %s has no edit here: is it in the hash (Row.canonical)?", col)
		}
		t.Run(col, func(t *testing.T) {
			o := options(t)
			s := open(t, o)
			write(t, s, 5)
			db := raw(t, o.Dir)
			do(t, db, "DROP TRIGGER audit_rows_stay")
			do(t, db, "UPDATE audit SET "+col+" = ? WHERE seq = 3", value)
			wantBreak(t, s, 3)
		})
	}
}

// The encoding of a row is a contract: an audit written by one version is
// checked by the next. The expected hash was computed apart from this code,
// as SHA-256 of the previous hash and the JSON array of the fields.
func TestChainHashOfAKnownRow(t *testing.T) {
	r := Row{Seq: 1, At: "2026-12-14T10:00:00Z", Who: WhoPerson, Account: "0", PID: 42,
		Program: "/usr/bin/zoyya", Command: "rule create", Args: []byte(`{"action":"deny"}`),
		Outcome: OutcomeOK, StateBefore: "before", StateAfter: "after", Prev: zeroHash}
	const want = "77a6fb0f752bb8fc3fd25f49a64bf728d317aa8d1e18079e6d41ddf72fdebcd1"
	if got := chainHash(r.Prev, r.canonical()); got != want {
		t.Fatalf("hash %s; want %s", got, want)
	}
}

// JSON turns invalid UTF-8 into the replacement character, so a stored
// replacement character changed to a raw byte would hash the same. The
// check refuses text that is not UTF-8.
func TestCheckRejectsAFieldThatIsNotUTF8(t *testing.T) {
	o := options(t)
	s := open(t, o)
	e := entry(0)
	e.Program = "/bin/a" + string(utf8.RuneError) + "b"
	if _, err := s.Audit(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	wantChecks(t, s, 1)
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET program = CAST(X'2F62696E2F61FF62' AS TEXT) WHERE seq = 1")
	wantBreak(t, s, 1)
}

// A value its Go field cannot hold is an edit like any other: Check names
// the row instead of failing to read the log.
func TestCheckNamesARowWithAValueItCannotRead(t *testing.T) {
	for col, value := range map[string]any{
		"dry_run": 2,
		"pid":     int64(1) << 40,
	} {
		t.Run(col, func(t *testing.T) {
			o := options(t)
			s := open(t, o)
			write(t, s, 5)
			db := raw(t, o.Dir)
			do(t, db, "DROP TRIGGER audit_rows_stay")
			do(t, db, "UPDATE audit SET "+col+" = ? WHERE seq = 3", value)
			wantBreak(t, s, 3)
		})
	}
}

// Rows removed from the start with the mark in meta set by hand do not pass
// for a prune: the newest prune row of the daemon must name the mark.
func TestCheckWantsThePruneRowThatNamesTheStart(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		prune bool  // a real prune removes row 1 first and writes row 5
		cut   int64 // then rows up to this one are removed by hand
		want  int64
	}{
		"rows removed with no prune row":    {false, 2, 3},
		"the mark moved past the prune row": {true, 3, 5},
	} {
		t.Run(name, func(t *testing.T) {
			clk := &clock{t: t0}
			o := options(t)
			o.Now = clk.Now
			s := open(t, o)
			write(t, s, 1)
			clk.Set(t0.Add(400 * 24 * time.Hour))
			write(t, s, 3)
			if c.prune {
				if res, err := s.Prune(ctx); err != nil || res.Audit != 1 {
					t.Fatalf("Prune = %+v, %v; want row 1 removed", res, err)
				}
			}
			db := raw(t, o.Dir)
			var hash string
			if err := db.QueryRow("SELECT hash FROM audit WHERE seq = ?", c.cut).Scan(&hash); err != nil {
				t.Fatal(err)
			}
			do(t, db, "DELETE FROM audit WHERE seq <= ?", c.cut)
			do(t, db, `INSERT INTO meta (key, value) VALUES ('pruned_to', ?)
				ON CONFLICT (key) DO UPDATE SET value = excluded.value`, fmt.Sprintf("%d %s", c.cut, hash))
			wantBreak(t, s, c.want)
		})
	}
}

// A pending row with a value its field cannot hold is named at start and in
// the list, as Check names it: the row was edited.
func TestOpenAndListNameARowWithAValueTheyCannotRead(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	s := open(t, o)
	if _, err := s.Audit(ctx, Entry{Who: WhoPerson, Account: "0", Command: "rule create"}); err != nil {
		t.Fatal(err)
	}
	write(t, s, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db := raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET pid = ? WHERE seq = 1", int64(1)<<40)
	_, err := Open(ctx, o)
	var ce *ChainError
	if !errors.As(err, &ce) || ce.Seq != 1 {
		t.Fatalf("Open = %v; want a ChainError at row 1", err)
	}

	// The mark of a pending row names the row too, on its own: the check
	// of the whole chain at start comes before it, so this is its second
	// line.
	o = options(t)
	s = open(t, o)
	if _, err := s.Audit(ctx, Entry{Who: WhoPerson, Account: "0", Command: "rule create"}); err != nil {
		t.Fatal(err)
	}
	db = raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET pid = ? WHERE seq = 1", int64(1)<<40)
	if err := s.markInterrupted(ctx); !errors.As(err, &ce) || ce.Seq != 1 {
		t.Fatalf("markInterrupted = %v; want a ChainError at row 1", err)
	}

	o = options(t)
	s = open(t, o)
	write(t, s, 3)
	db = raw(t, o.Dir)
	do(t, db, "DROP TRIGGER audit_rows_stay")
	do(t, db, "UPDATE audit SET dry_run = 2 WHERE seq = 2")
	if _, err := rowsOf(s.List(ctx, ListOptions{})); !errors.As(err, &ce) || ce.Seq != 2 {
		t.Fatalf("List = %v; want a ChainError at row 2", err)
	}
}

// Only the prune writes the prune row: any other writer of the row could
// explain away rows removed from the start.
func TestAuditRefusesThePruneRow(t *testing.T) {
	s := open(t, options(t))
	_, err := s.Audit(context.Background(), Entry{Who: WhoDaemon, Command: CommandPrune, Outcome: OutcomeOK,
		Args: []Arg{{Name: "to", Value: "2"}}})
	if err == nil {
		t.Fatal("Audit took a prune row")
	}
	wantChecks(t, s, 0)
}

// At start the whole chain is checked, not only its head: a row removed
// from the middle keeps the log shut.
func TestOpenChecksTheWholeChain(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 5)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	do(t, raw(t, o.Dir), "DELETE FROM audit WHERE seq = 3")
	_, err := Open(context.Background(), o)
	var ce *ChainError
	if !errors.As(err, &ce) || ce.Seq != 3 {
		t.Fatalf("Open = %v; want a ChainError at row 3", err)
	}
}

// The outcome row is written even when the caller gave up while the change
// was applied: the change happened, so its row must say so.
func TestChangeRecordsTheOutcomeAfterTheCallerGaveUp(t *testing.T) {
	s := open(t, options(t))
	ctx, cancel := context.WithCancel(context.Background())
	err := s.Change(ctx, Entry{Who: WhoPerson, Command: "rule create"}, func(context.Context) (string, error) {
		cancel()
		return "after", nil
	})
	if err != nil {
		t.Fatalf("Change = %v; want the outcome recorded", err)
	}
	rows, err := rowsOf(s.List(context.Background(), ListOptions{Limit: 1}))
	if err != nil || len(rows) != 1 || rows[0].Ref != 1 || rows[0].Outcome != OutcomeOK {
		t.Fatalf("rows %+v %v; want the ok mark of row 1", rows, err)
	}
}

// A change that was applied and whose outcome row failed is its own case:
// not a refusal, because the change happened.
func TestChangeSaysWhenTheOutcomeRowFailed(t *testing.T) {
	o := options(t)
	calls := 0
	o.fault = func(step string) error {
		if step == "insert" {
			calls++
			if calls == 2 {
				return errors.New("disk error")
			}
		}
		return nil
	}
	s := open(t, o)
	applied := false
	err := s.Change(context.Background(), Entry{Who: WhoPerson, Command: "rule create"},
		func(context.Context) (string, error) { applied = true; return "after", nil })
	if !applied || !errors.Is(err, ErrOutcomeNotRecorded) || errors.Is(err, ErrLogFailed) {
		t.Fatalf("Change = %v, applied %v; want ErrOutcomeNotRecorded and not ErrLogFailed", err, applied)
	}
}

// A change whose apply panics gets its outcome row, "interrupted", and the
// panic goes on to the caller.
func TestChangeRecordsAPanicAsInterrupted(t *testing.T) {
	s := open(t, options(t))
	func() {
		defer func() {
			if p := recover(); p != "apply broke" {
				t.Fatalf("recovered %v; want the panic of apply", p)
			}
		}()
		_ = s.Change(context.Background(), Entry{Who: WhoPerson, Account: "0", Command: "rule create"},
			func(context.Context) (string, error) { panic("apply broke") })
	}()
	rows, err := rowsOf(s.List(context.Background(), ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Ref != 1 || rows[0].Outcome != OutcomeInterrupted || rows[0].Who != WhoPerson {
		t.Fatalf("rows %+v; want row 1 marked interrupted", rows)
	}
	wantChecks(t, s, 2)
}

// A pending row left without its outcome by a crash is marked at the next
// start by the daemon, once: the chain checks and the list shows it.
func TestOpenMarksAChangeACrashLeftPendingAsInterrupted(t *testing.T) {
	ctx := context.Background()
	o := options(t)
	s := open(t, o)
	pending, err := s.Audit(ctx, Entry{Who: WhoPerson, Account: "0", Command: "rule create"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Change(ctx, Entry{Who: WhoPerson, Account: "0", Command: "rule remove"},
		func(context.Context) (string, error) { return "after", nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s = open(t, o)
		rows, err := rowsOf(s.List(ctx, ListOptions{}))
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 4 {
			t.Fatalf("%d rows; want the 3 written and one mark", len(rows))
		}
		m := rows[0]
		if m.Ref != pending || m.Who != WhoDaemon || m.Outcome != OutcomeInterrupted || m.Command != "rule create" ||
			m.Account != "0" {
			t.Fatalf("newest row %+v; want the daemon's interrupted mark of row %d", m, pending)
		}
		wantChecks(t, s, 4)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWriterSyncsEveryCommit(t *testing.T) {
	s := open(t, options(t))
	var mode int
	if err := s.w.QueryRow("PRAGMA synchronous").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != 2 { // FULL: the audit row is on disk before the change applies
		t.Fatalf("synchronous = %d; want 2 (FULL)", mode)
	}
}

// rowsOf is the rows of a page of List.
func rowsOf(p AuditPage, err error) ([]Row, error) { return p.Rows, err }
