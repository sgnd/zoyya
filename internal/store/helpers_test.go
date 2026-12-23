//go:build linux || darwin

package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func me() uint32 { return uint32(os.Geteuid()) }

// clock is a settable time for retention tests.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// use makes o run on c: the wall clock and the time zoyyad ran both
// follow c from now, so moving c is time passing, not a jump.
func (c *clock) use(o *Options) {
	start := c.Now()
	o.Now = c.Now
	o.elapsed = func() time.Duration { return c.Now().Sub(start) }
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// options are the options of a fresh store in its own folder. A prune
// keeps only the newest audit row whatever its time, so tests of the audit
// keep need few rows; the tests of AuditKeepRows set it back.
func options(t *testing.T) Options {
	t.Helper()
	return Options{Dir: filepath.Join(t.TempDir(), "state"), Owner: me(), keepRows: 1}
}

// open opens a store and closes it at the end of the test.
func open(t *testing.T, o Options) *Store {
	t.Helper()
	s, err := Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// entry is a refusal row: final, so it needs no mark.
func entry(i int) Entry {
	return Entry{Who: WhoAgent, Account: "501", PID: int32(100 + i), Program: "/usr/bin/agent",
		AgentName: "claude", Command: "rule create",
		Args:    []Arg{{Name: "program", Value: fmt.Sprintf("app-%d", i)}, {Name: "action", Value: "allow"}},
		Outcome: "NEEDS_PERSON"}
}

// write records n final rows.
func write(t *testing.T, s *Store, n int) {
	t.Helper()
	for i := range n {
		if _, err := s.Audit(context.Background(), entry(i)); err != nil {
			t.Fatal(err)
		}
	}
}

// raw opens the database outside the store, the way someone who edits the
// file would: no defensive mode, no store checks.
func raw(t *testing.T, dir string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func do(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func count(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// waitWritten waits until n connection rows were written or counted.
func waitWritten(t *testing.T, s *Store, n uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := s.Stats()
		if st.Written+st.Dropped+st.Invalid+st.Failed >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 10s for %d connection rows; stats %+v", n, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func conn(seen time.Time, host string) Connection {
	return Connection{SeenAt: seen, Account: "501", Program: Program{Path: "/usr/bin/curl"},
		Direction: "out", Host: host, HostSource: "dns", IP: "192.0.2.1", Port: 443, Protocol: "tcp",
		Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
}
