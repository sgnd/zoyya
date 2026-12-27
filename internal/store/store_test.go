//go:build linux || darwin

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestFilesAreMode0600AndTheFolder0700(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 3)
	s.Observe(conn(time.Now(), "example.com"))
	waitWritten(t, s, 1)
	fi, err := os.Lstat(o.Dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("folder: %v %v; want 0700", fi, err)
	}
	for _, name := range []string{FileName, FileName + "-wal", FileName + "-shm"} {
		fi, err := os.Lstat(filepath.Join(o.Dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %04o; want 0600", name, fi.Mode().Perm())
		}
	}
}

func TestExistsSaysWhetherZoyyadRanBefore(t *testing.T) {
	o := options(t)
	if Exists(o.Dir) {
		t.Fatal("Exists before the first Open")
	}
	s := open(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !Exists(o.Dir) {
		t.Fatal("not Exists after Open")
	}
	// A link in its place is a doubt, and a doubt counts as yes.
	other := t.TempDir()
	if err := os.Symlink(filepath.Join(other, "gone"), filepath.Join(other, FileName)); err != nil {
		t.Fatal(err)
	}
	if !Exists(other) {
		t.Fatal("a dangling link counts as no log")
	}
}

func TestWrongFileModeIsRefused(t *testing.T) {
	ctx := context.Background()
	made := func(t *testing.T) Options {
		o := options(t)
		s := open(t, o)
		write(t, s, 1)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		return o
	}
	cases := map[string]struct {
		spoil func(t *testing.T, o Options)
		want  error
	}{
		"database readable by others": {func(t *testing.T, o Options) {
			if err := os.Chmod(filepath.Join(o.Dir, FileName), 0o644); err != nil {
				t.Fatal(err)
			}
		}, ErrFileMode},
		"wal readable by others": {func(t *testing.T, o Options) {
			if err := os.WriteFile(filepath.Join(o.Dir, FileName+"-wal"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(o.Dir, FileName+"-wal"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, ErrFileMode},
		"folder open to others": {func(t *testing.T, o Options) {
			if err := os.Chmod(o.Dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}, ErrFileMode},
		"folder above writable by others": {func(t *testing.T, o Options) {
			if err := os.Chmod(filepath.Dir(o.Dir), 0o777); err != nil {
				t.Fatal(err)
			}
		}, ErrUntrusted},
		"link in place of the database": {func(t *testing.T, o Options) {
			p := filepath.Join(o.Dir, FileName)
			if err := os.Rename(p, p+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".real", p); err != nil {
				t.Fatal(err)
			}
		}, ErrUntrusted},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := made(t)
			c.spoil(t, o)
			if s, err := Open(ctx, o); !errors.Is(err, c.want) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("Open = %v; want %v", err, c.want)
			}
		})
	}
	t.Run("new folder under an open one", func(t *testing.T) {
		o := options(t)
		if err := os.Chmod(filepath.Dir(o.Dir), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, o); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("Open = %v; want ErrUntrusted", err)
		}
		if _, err := os.Lstat(o.Dir); !os.IsNotExist(err) {
			t.Fatalf("the folder was made: %v", err)
		}
	})
}

func TestOptionsAreChecked(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"retention over a year":   func(o *Options) { o.Retention = MaxRetention + time.Hour },
		"negative retention":      func(o *Options) { o.Retention = -time.Hour },
		"audit kept under a year": func(o *Options) { o.AuditKeep = 30 * 24 * time.Hour },
		"negative size cap":       func(o *Options) { o.MaxBytes = -1 },
		"queue over its limit":    func(o *Options) { o.QueueSize = MaxQueueSize + 1 },
		"migrations out of order": func(o *Options) { o.migrations = []migration{{2, schemaV1}} },
		"relative folder":         func(o *Options) { o.Dir = "state" },
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			mod(&o)
			if s, err := Open(context.Background(), o); err == nil {
				_ = s.Close()
				t.Fatal("Open took it")
			}
		})
	}
}

func TestRetentionKeepsAudit(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	db := raw(t, o.Dir)

	write(t, s, 1) // row 1 at t0
	s.Observe(conn(t0, "old.example"))
	clk.Set(t0.Add(40 * 24 * time.Hour))
	write(t, s, 1) // row 2 at t0 + 40 days
	s.Observe(conn(clk.Now(), "new.example"))
	waitWritten(t, s, 2)

	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Connections != 1 || res.Audit != 0 || count(t, db, "connections") != 1 || count(t, db, "audit") != 2 {
		t.Fatalf("after 40 days: %+v; want the old connection gone and both audit rows kept", res)
	}
	wantChecks(t, s, 2)

	// The keep is measured from the newest row: with no row for a year,
	// nothing is old enough.
	clk.Set(t0.Add(400 * 24 * time.Hour))
	if res, err = s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if res.Audit != 0 || count(t, db, "audit") != 2 {
		t.Fatalf("after 400 days without a row: %+v; want both audit rows kept", res)
	}

	write(t, s, 1) // row 3 at t0 + 400 days: row 1 is over a year older, row 2 is not
	if res, err = s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if res.Audit != 1 || count(t, db, "audit") != 3 {
		t.Fatalf("after 400 days: %+v; want only row 1 pruned and the prune's row added", res)
	}
	got := wantChecks(t, s, 3)
	if got.From.Seq != 1 || got.Head.Seq != 4 {
		t.Fatalf("check %+v; want from row 1 to row 4", got)
	}
	write(t, s, 1)
	wantChecks(t, s, 4)
}

// A clock set far ahead does not empty the audit: the keep is measured from
// the newest row as well as the clock, and the earlier of the two wins.
func TestPruneKeepsTheLastYearWhenTheClockJumpsAhead(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	write(t, s, 1) // row 1 at t0
	clk.Set(t0.Add(400 * 24 * time.Hour))
	write(t, s, 1) // row 2 at t0 + 400 days
	clk.Set(t0.Add((400 + 730) * 24 * time.Hour))
	res, err := s.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Audit != 1 {
		t.Fatalf("prune %+v; want only row 1 removed", res)
	}
	got := wantChecks(t, s, 2)
	if got.From.Seq != 1 || got.Head.Seq != 3 {
		t.Fatalf("check %+v; want row 2 and the prune's row 3", got)
	}
	// The prune's own row carries the clock that is ahead. It is not a
	// measure of time: more prunes, at that clock and later, keep row 2.
	for _, days := range []int{400 + 730, 400 + 730 + 400} {
		clk.Set(t0.Add(time.Duration(days) * 24 * time.Hour))
		if res, err = s.Prune(ctx); err != nil {
			t.Fatal(err)
		}
		if res.Audit != 0 {
			t.Fatalf("prune at day %d: %+v; want nothing more removed", days, res)
		}
		if got := wantChecks(t, s, 2); got.From.Seq != 1 {
			t.Fatalf("check %+v; want the chain to start after row 1 still", got)
		}
	}
}

// A row in the middle stamped later than the rows after it holds the prune
// at that row for as long as its time is ahead. The prune says so, names the
// row and leaves the audit whole; the rest of the prune still runs.
func TestPruneReportsARowStampedLaterThanTheRowsAfterIt(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	write(t, s, 1) // row 1 at t0
	clk.Set(t0.Add(3000 * 24 * time.Hour))
	write(t, s, 1) // row 2 at t0 + 3000 days: the clock was wrong for one write
	clk.Set(t0.Add(10 * 24 * time.Hour))
	write(t, s, 1) // row 3 at t0 + 10 days
	s.Observe(conn(t0, "old.example"))
	waitWritten(t, s, 1)
	clk.Set(t0.Add(500 * 24 * time.Hour))
	write(t, s, 1) // row 4 at t0 + 500 days: rows 1 and 3 are over a year older
	res, err := s.Prune(ctx)
	var oe *OrderError
	if !errors.As(err, &oe) || !errors.Is(err, ErrTimeOrder) || oe.Seq != 2 {
		t.Fatalf("Prune = %+v, %v; want ErrTimeOrder naming row 2", res, err)
	}
	db := raw(t, o.Dir)
	if res.Audit != 0 || count(t, db, "audit") != 4 {
		t.Fatalf("prune %+v; want the audit untouched", res)
	}
	if res.Connections != 1 {
		t.Fatalf("prune %+v; want the old connection removed", res)
	}
	wantChecks(t, s, 4)
}

// The chain explains its own start: before rows are removed, a row of the
// daemon names the rows it removes and the hash of the last one, and the
// anchor sees it.
func TestPruneWritesWhatItRemovesIntoTheChain(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	a := &anchors{}
	o.Anchor = a
	s := open(t, o)
	write(t, s, 2) // rows 1 and 2 at t0
	clk.Set(t0.Add(400 * 24 * time.Hour))
	write(t, s, 1) // row 3
	before, err := rowsOf(s.List(ctx, ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	two := before[1]
	if _, err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := rowsOf(s.List(ctx, ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	mark := rows[0]
	wantArgs := `{"from":"1","hash":"` + two.Hash + `","to":"2"}`
	if mark.Seq != 4 || mark.Who != WhoDaemon || mark.Command != "audit prune" ||
		mark.Outcome != OutcomeOK || string(mark.Args) != wantArgs {
		t.Fatalf("newest row %+v; want the daemon's prune row with args %s", mark, wantArgs)
	}
	got := wantChecks(t, s, 2)
	if got.From != (Head{Seq: 2, Hash: two.Hash}) {
		t.Fatalf("check starts at %+v; want row 2, the one the prune row names", got.From)
	}
	if n := len(a.heads); n == 0 || a.heads[n-1] != got.Head {
		t.Fatalf("anchored %+v; want the prune row's head %+v last", a.heads, got.Head)
	}
}

// A clock behind the newest row, by less than ClockSlack, is wrong for the
// audit: the audit is not pruned, and the rest of the prune still runs.
// Further behind, the whole prune by time is skipped (see prune_test.go).
func TestPruneRefusesTheAuditWhenTheClockIsBehind(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	o := options(t)
	clk.use(&o)
	s := open(t, o)
	write(t, s, 1)
	s.Observe(conn(t0, "old.example"))
	waitWritten(t, s, 1)
	clk.Set(t0.Add(800 * 24 * time.Hour))
	write(t, s, 1)                                // row 2 at t0 + 800 days
	clk.Set(t0.Add(800*24*time.Hour - time.Hour)) // behind, within ClockSlack
	res, err := s.Prune(ctx)
	if !errors.Is(err, ErrClockBehind) {
		t.Fatalf("Prune = %+v, %v; want ErrClockBehind", res, err)
	}
	db := raw(t, o.Dir)
	if res.Audit != 0 || count(t, db, "audit") != 2 {
		t.Fatalf("prune %+v; want the audit untouched", res)
	}
	if res.Connections != 1 || count(t, db, "connections") != 0 {
		t.Fatalf("prune %+v; want the old connection removed", res)
	}
	wantChecks(t, s, 2)
}

func TestSizeCapRemovesConnectionsNeverAudit(t *testing.T) {
	o := options(t)
	o.MaxBytes = 1
	s := open(t, o)
	write(t, s, 20)
	for i := range 50 { // each its own host, so none folds into another
		s.Observe(conn(time.Now(), "h"+strconv.Itoa(i)+".example"))
	}
	waitWritten(t, s, 50)
	res, err := s.Prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	db := raw(t, o.Dir)
	if !res.OverCap || res.Connections != 50 || res.Audit != 0 || count(t, db, "connections") != 0 {
		t.Fatalf("prune %+v; want every connection gone, the audit kept and still over the cap", res)
	}
	wantChecks(t, s, 20)
}

// hostile is outside text that tries to forge a log line, move the
// terminal, reorder what is shown, break the SQL or fill the disk.
const hostile = "/bin/evil\n\x1b[31mzoyya audit seq=1 hash=00\r\u202egpj.exe\x00\xff'); DROP TABLE audit; --"

func TestHostileStringsAreEscapedAndBounded(t *testing.T) {
	o := options(t)
	s := open(t, o)
	long := strings.Repeat("a", 3*MaxPath)
	if _, err := s.Audit(context.Background(), Entry{Who: WhoAgent, Account: hostile, Program: hostile + long,
		AgentName: long, Command: hostile, Args: []Arg{{Name: hostile, Value: hostile + long}},
		Outcome: "NEEDS_PERSON"}); err != nil {
		t.Fatal(err)
	}
	c := conn(time.Now(), hostile+long)
	c.Program.Path = hostile + long
	c.Parents = []string{hostile, long}
	s.Observe(c)
	waitWritten(t, s, 1)
	if st := s.Stats(); st.Written != 1 {
		t.Fatalf("stats %+v", st)
	}
	db := raw(t, o.Dir)
	checkText := func(table, col string, max int) {
		t.Helper()
		var v string
		if err := db.QueryRow("SELECT " + col + " FROM " + table + " LIMIT 1").Scan(&v); err != nil {
			t.Fatalf("%s.%s: %v", table, col, err)
		}
		if len(v) > max || !utf8.ValidString(v) || strings.ContainsAny(v, "\n\r\x1b\x00\u202e") {
			t.Errorf("%s.%s = %q (%d bytes); want escaped text of at most %d bytes", table, col, v, len(v), max)
		}
	}
	checkText("audit", "account", MaxShort)
	checkText("audit", "program", MaxPath)
	checkText("audit", "agent_name", MaxShort)
	checkText("audit", "command", MaxShort)
	checkText("audit", "args", MaxArgs)
	checkText("connections", "host", MaxHost)
	checkText("connections", "parents", MaxArgs)
	checkText("programs", "path", MaxPath)
	if count(t, db, "audit") != 1 {
		t.Fatal("the audit table lost its row")
	}
	var program string
	if err := db.QueryRow("SELECT program FROM audit").Scan(&program); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(program, `/bin/evil\n\x1b[31mzoyya audit seq=1 hash=00\r\u202egpj.exe\x00\xff'); DROP TABLE audit; --`) ||
		!strings.HasSuffix(program, cutMark) {
		t.Fatalf("program %q; want the escaped text, cut and marked", program[:min(len(program), 200)])
	}
	wantChecks(t, s, 1)
}

func TestCleanEscapes(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"plain", 100, "plain"},
		{"héllo 世界", 100, "héllo 世界"},
		{"a\nb\rc\td", 100, `a\nb\rc\td`},
		{"\x1b[31m", 100, `\x1b[31m`},
		{"\x00\x7f", 100, `\x00\x7f`},
		{"\xff", 100, `\xff`},
		{"\u202e\u2066\u2028\ufeff\u0085", 100, `\u202e\u2066\u2028\ufeff\u0085`},
		{`a\nb`, 100, `a\\nb`},
		{"abcdefghij", 10, "abcdefghij"},
		{"abcdefghijk", 10, "abcdefg..."},
		{strings.Repeat("\n", 100), 10, `\n\n\n...`}, // never half an escape
		{"世界世界世界", 10, "世界..."},                      // never half a character
	} {
		if got := clean(c.in, c.max); got != c.want {
			t.Errorf("clean(%q, %d) = %q; want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestSecretsNeverReachTheDatabase(t *testing.T) {
	o := options(t)
	s := open(t, o)
	marked, named := "hunter2-marked-secret-value", "tok-named-secret-value-123"
	if _, err := s.Audit(context.Background(), Entry{Who: WhoBreakGlass, Command: "service management break-glass",
		Args:    []Arg{{Name: "code", Value: marked, Secret: true}, {Name: "api-token", Value: named}},
		Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	rows, err := rowsOf(s.List(context.Background(), ListOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	short := func(v string) string {
		sum := sha256.Sum256([]byte(v))
		return "[secret sha256:" + hex.EncodeToString(sum[:])[:8] + "]"
	}
	want := `{"api-token":"` + short(named) + `","code":"` + short(marked) + `"}`
	if string(rows[0].Args) != want {
		t.Fatalf("args %s; want %s", rows[0].Args, want)
	}
	grep := func() {
		t.Helper()
		for _, name := range []string{FileName, FileName + "-wal", FileName + "-shm"} {
			b, err := os.ReadFile(filepath.Join(o.Dir, name))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range []string{marked, named} {
				if bytes.Contains(b, []byte(v)) {
					t.Errorf("%s holds a secret value", name)
				}
			}
		}
	}
	grep()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	grep()
}

func TestQueueFullDropsConnectionRowsNeverAuditRows(t *testing.T) {
	o := options(t)
	o.QueueSize = 4
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o.beforeFlush = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	s := open(t, o)
	s.Observe(conn(time.Now(), "first.example"))
	<-entered           // the writer holds one row and waits
	for i := range 10 { // each its own host, so none folds into another
		s.Observe(conn(time.Now(), "flood"+strconv.Itoa(i)+".example"))
	}
	if st := s.Stats(); st.Dropped != 6 {
		t.Fatalf("stats %+v; want 6 dropped (4 queued)", st)
	}
	write(t, s, 20) // the queue is full: audit rows still go in
	wantChecks(t, s, 20)
	close(release)
	waitWritten(t, s, 11)
	if st := s.Stats(); st.Written != 5 || st.Dropped != 6 {
		t.Fatalf("stats %+v; want 5 written, 6 dropped", st)
	}
	if n := count(t, raw(t, o.Dir), "connections"); n != 5 {
		t.Fatalf("%d connection rows; want 5", n)
	}
}

func TestInvalidConnectionRowsAreCountedNotWritten(t *testing.T) {
	s := open(t, options(t))
	bad := conn(time.Now(), "example.com")
	bad.Verdict = "maybe"
	s.Observe(bad)
	s.Observe(conn(time.Now(), "example.com"))
	waitWritten(t, s, 2)
	if st := s.Stats(); st.Invalid != 1 || st.Written != 1 {
		t.Fatalf("stats %+v; want 1 invalid, 1 written", st)
	}
}

func TestCloseWritesQueuedRowsAndLeavesNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	o := options(t)
	s, err := Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 { // each its own host, so none folds into another
		s.Observe(conn(time.Now(), "h"+strconv.Itoa(i)+".example"))
	}
	write(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := s.Audit(context.Background(), entry(0)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Audit after Close: %v; want ErrClosed", err)
	}
	if _, err := s.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Check after Close: %v; want ErrClosed", err)
	}
	s.Observe(conn(time.Now(), "late.example"))
	if st := s.Stats(); st.Written != 3 || st.Dropped != 1 {
		t.Fatalf("stats %+v; want 3 written, 1 dropped after Close", st)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after Close; %d before Open", runtime.NumGoroutine(), before)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := count(t, raw(t, o.Dir), "connections"); n != 3 {
		t.Fatalf("%d connection rows after reopening; want 3", n)
	}
}

// Close waits for the queued connection rows for one deadline in all, not
// one per batch: on a disk that does not answer it returns at the deadline,
// says so, and counts the rows still queued as dropped.
func TestCloseGivesUpOnAStuckDiskAtItsDeadline(t *testing.T) {
	o := options(t)
	o.closeWait = 200 * time.Millisecond
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o.beforeFlush = func() {
		once.Do(func() {
			close(entered)
			<-release // the disk does not answer
		})
	}
	s, err := Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	s.Observe(conn(time.Now(), "first.example"))
	<-entered
	for range 3 {
		s.Observe(conn(time.Now(), "queued.example"))
	}
	// The disk answers after 3 seconds at the latest, so a Close that waits
	// for it fails here instead of hanging.
	var freed sync.Once
	free := func() { freed.Do(func() { close(release) }) }
	time.AfterFunc(3*time.Second, free)
	start := time.Now()
	err = s.Close()
	took := time.Since(start)
	free()
	if !errors.Is(err, ErrCloseTimeout) {
		t.Fatalf("Close = %v after %v; want ErrCloseTimeout", err, took)
	}
	if took > 2*time.Second {
		t.Fatalf("Close took %v; want about its deadline of 200ms", took)
	}
	if st := s.Stats(); st.Dropped != 3 {
		t.Fatalf("stats %+v; want the 3 queued rows dropped", st)
	}
	if _, err := s.Audit(context.Background(), entry(0)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Audit after Close: %v; want ErrClosed", err)
	}
	waitWritten(t, s, 4) // the held row ends too, written or failed
}

func TestNewerSchemaIsRefused(t *testing.T) {
	o := options(t)
	s := open(t, o)
	write(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db := raw(t, o.Dir)
	do(t, db, "PRAGMA user_version = 99")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(context.Background(), o); !errors.Is(err, ErrSchemaNewer) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("Open = %v; want ErrSchemaNewer", err)
	}
	var v int
	if err := raw(t, o.Dir).QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 99 {
		t.Fatalf("version %d %v; want 99 left as it was", v, err)
	}
}

func TestMigrationHookRunsForwardWithABackup(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}}
	s := open(t, o)
	write(t, s, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	o.migrations = []migration{{1, schemaV1}, {2, "CREATE TABLE extra (x INTEGER) STRICT;"}}
	s = open(t, o)
	wantChecks(t, s, 2)
	db := raw(t, o.Dir)
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 2 {
		t.Fatalf("version %d %v; want 2", v, err)
	}
	count(t, db, "extra")
	if _, err := os.Lstat(filepath.Join(o.Dir, FileName+"-v1")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy from before the migration: %v; want it removed once the database checks", err)
	}
}

// A copy left from an older version (an earlier start could not remove it)
// goes at the next good Open; a copy of the current version, and other
// files, stay.
func TestALeftoverCopyGoesAtTheNextGoodOpen(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}, {2, "CREATE TABLE extra (x INTEGER) STRICT;"}}
	s := open(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileName + "-v1", FileName + "-v2", FileName + "-vx"} {
		if err := os.WriteFile(filepath.Join(o.Dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s = open(t, o)
	if err := s.OldCopyError(); err != nil {
		t.Fatalf("OldCopyError = %v; want nil", err)
	}
	if _, err := os.Lstat(filepath.Join(o.Dir, FileName+"-v1")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the v1 copy: %v; want it removed", err)
	}
	for _, name := range []string{FileName + "-v2", FileName + "-vx"} {
		if _, err := os.Lstat(filepath.Join(o.Dir, name)); err != nil {
			t.Fatalf("%s: %v; want it left", name, err)
		}
	}
	if k := s.KeptCopies(); len(k) != 1 || k[0] != FileName+"-v2" {
		t.Fatalf("KeptCopies = %v; want the v2 copy only", k)
	}
}

// A copy that cannot be removed does not stop Open: OldCopyError says why,
// and the next Open tries again.
func TestACopyThatDoesNotGoLeavesTheLogOpen(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}, {2, "CREATE TABLE extra (x INTEGER) STRICT;"}}
	s := open(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(o.Dir, FileName+"-v1")
	if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o700); err != nil { // a folder that is not empty does not go
		t.Fatal(err)
	}
	s, err := Open(context.Background(), o)
	if err != nil {
		t.Fatalf("Open = %v; want the log open", err)
	}
	if s.OldCopyError() == nil {
		_ = s.Close()
		t.Fatal("OldCopyError = nil; want why the copy is left")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(stuck, "x")); err != nil {
		t.Fatal(err)
	}
	s = open(t, o)
	if err := s.OldCopyError(); err != nil {
		t.Fatalf("OldCopyError = %v after a retry; want nil", err)
	}
	if _, err := os.Lstat(stuck); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy after a retry: %v; want it removed", err)
	}
}

// The copy is the rollback point while the migration runs: a migration that
// fails leaves it there, beside the database of the old version.
func TestAFailedMigrationKeepsTheCopy(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}}
	s := open(t, o)
	write(t, s, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	o.migrations = []migration{{1, schemaV1}, {2, "NOT SQL;"}}
	if s, err := Open(context.Background(), o); err == nil {
		_ = s.Close()
		t.Fatal("Open took a migration that fails")
	}
	fi, err := os.Lstat(filepath.Join(o.Dir, FileName+"-v1"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy: %v %v; want the 0600 copy kept", fi, err)
	}
	var v int
	if err := raw(t, o.Dir).QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Fatalf("version %d %v; want 1", v, err)
	}
}

// Version 2 lets a row's host source be unconfirmed. A database of version
// 1 keeps its rows and its indexes; the copy from before the migration goes
// once the migrated database checks.
func TestMigrationToVersion2KeepsTheRows(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}}
	s := open(t, o)
	s.Observe(conn(time.Now(), "old.example"))
	waitWritten(t, s, 1)
	unconfirmed := conn(time.Now(), "new.example")
	unconfirmed.HostSource = "unconfirmed"
	s.Observe(unconfirmed)
	waitWritten(t, s, 2)
	if st := s.Stats(); st.Written != 1 || st.Failed != 1 {
		t.Fatalf("stats %+v; version 1 takes no unconfirmed row", st)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	o.migrations = migrations
	s = open(t, o)
	s.Observe(unconfirmed)
	waitWritten(t, s, 1)
	if st := s.Stats(); st.Written != 1 {
		t.Fatalf("stats %+v", st)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db := raw(t, o.Dir)
	rows, err := db.Query("SELECT host, host_source FROM connections ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var host, source string
		if err := rows.Scan(&host, &source); err != nil {
			t.Fatal(err)
		}
		got = append(got, host+" "+source)
	}
	if len(got) != 2 || got[0] != "old.example dns" || got[1] != "new.example unconfirmed" {
		t.Fatalf("rows %v", got)
	}
	var indexes int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'index' AND tbl_name = 'connections' AND name LIKE 'connections_%'").Scan(&indexes); err != nil || indexes != 3 {
		t.Fatalf("%d indexes on connections, %v", indexes, err)
	}
	if _, err := os.Lstat(filepath.Join(o.Dir, FileName+"-v1")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy from before the migration: %v; want it removed", err)
	}
	if _, err := db.Exec(`INSERT INTO connections (seen_at, last_seen_at, account, program_id, direction, host_source, port, verdict, decided_by)
		VALUES ('x', 'x', '1', 1, 'out', 'guessed', 1, 'allow', 'mode')`); err == nil {
		t.Fatal("a host source outside the list was taken")
	}
}

// Version 3 gives each traffic row its account, inside the key, so the
// bytes of two accounts never add into one row. A database of version 2
// keeps its traffic rows, under no account, which only a reader of every
// account sees. Its copy holds the rows of version 2 until a checked Open
// removes it.
func TestMigrationToVersion3GivesTrafficAnAccount(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}, {2, schemaV2}}
	s := open(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db := raw(t, o.Dir)
	do(t, db, `INSERT INTO programs (path, first_seen_at) VALUES ('/usr/bin/curl', '2026-12-01T00:00:00Z')`)
	do(t, db, `INSERT INTO traffic (bucket_at, bucket, program_id, up_bytes, down_bytes)
		VALUES ('2026-12-01T10:00:00Z', 'hour', 1, 10, 20)`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// A step after version 3 that fails stops this Open and keeps the copy
	// of version 2, so its data can be read: the row as it was, with no
	// account column.
	o.migrations = append(append([]migration{}, migrations...), migration{len(migrations) + 1, "NOT SQL;"})
	if s, err := Open(context.Background(), o); err == nil {
		_ = s.Close()
		t.Fatal("Open took a migration that fails")
	}
	backup := filepath.Join(o.Dir, FileName+"-v2")
	fi, err := os.Lstat(backup)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the copy from before the migration: %v %v; want a 0600 copy", fi, err)
	}
	cp, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: backup, RawQuery: "mode=ro"}).String())
	if err != nil {
		t.Fatal(err)
	}
	var v, up2, down2 int64
	if err := cp.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 2 {
		t.Fatalf("the copy has version %d %v; want 2", v, err)
	}
	if err := cp.QueryRow("SELECT up_bytes, down_bytes FROM traffic").Scan(&up2, &down2); err != nil || up2 != 10 || down2 != 20 {
		t.Fatalf("the copy's row %d %d %v; want 10 and 20", up2, down2, err)
	}
	if _, err := cp.Exec("SELECT account FROM traffic"); err == nil {
		t.Fatal("the copy has an account column; want the table of version 2")
	}
	if err := cp.Close(); err != nil {
		t.Fatal(err)
	}
	// The next good Open finds the database at version 3 and checked, and
	// removes the copy.
	o.migrations = migrations
	s = open(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(backup); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy after a checked migration: %v; want it removed", err)
	}
	db = raw(t, o.Dir)
	var account string
	var up, down int64
	if err := db.QueryRow("SELECT account, up_bytes, down_bytes FROM traffic").Scan(&account, &up, &down); err != nil {
		t.Fatal(err)
	}
	if account != "" || up != 10 || down != 20 {
		t.Fatalf("old row %q %d %d; want no account, 10 and 20", account, up, down)
	}
	do(t, db, `INSERT INTO traffic (bucket_at, bucket, account, program_id, up_bytes, down_bytes)
		VALUES ('2026-12-01T10:00:00Z', 'hour', '501', 1, 1, 1)`)
	if _, err := db.Exec(`INSERT INTO traffic (bucket_at, bucket, account, program_id)
		VALUES ('2026-12-01T10:00:00Z', 'hour', '501', 1)`); err == nil {
		t.Fatal("a second row of one account, program and bucket was taken")
	}
	var indexes int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'traffic_account_bucket'").Scan(&indexes); err != nil || indexes != 1 {
		t.Fatalf("%d account indexes on traffic, %v", indexes, err)
	}
}
