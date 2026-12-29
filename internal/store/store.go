package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// FileName is the database in the state folder.
const FileName = "zoyya.db"

// The defaults and bounds of Options.
const (
	DefaultRetention = 30 * 24 * time.Hour
	// MaxRetention is the longest span the retention setting takes.
	MaxRetention = 366 * 24 * time.Hour
	// AuditKeep is how long audit rows are kept at least, whatever the
	// retention of the rest.
	AuditKeep = 365 * 24 * time.Hour
	// AuditKeepRows is how many of the newest audit rows a prune always
	// keeps, whatever their time: a row stamped by a clock set far ahead
	// cannot then empty the audit. Audit rows are operator actions, a few a
	// day, so 1000 rows is months of history in well under a megabyte.
	AuditKeepRows = 1000
	// AuditMaxRows bounds the audit: past it a prune removes the oldest
	// rows down to nine tenths of it, so `audit check` stays well inside
	// the handler's timeout. Read rows go also inside the year; a change
	// row inside the year never goes. The prune row names every row it
	// removes.
	AuditMaxRows = 200000
	// MinAuditRows is the smallest row limit Options takes.
	MinAuditRows     = 1000
	DefaultMaxBytes  = 1 << 30
	DefaultQueueSize = 4096
	MaxQueueSize     = 1 << 20
	// CloseWait is how long Close waits for the queued connection rows in
	// all, before it gives up on the disk.
	CloseWait = 10 * time.Second
)

// timeFormat is how every time is stored: UTC, to the second.
const timeFormat = "2006-01-02T15:04:05Z"

// ErrClosed is the answer of a store that was closed.
var ErrClosed = errors.New("the log is closed")

// ErrCloseTimeout says that Close stopped waiting for the disk.
var ErrCloseTimeout = errors.New("the log did not close in time")

// Options make a Store.
type Options struct {
	// Dir is the state folder; the database is Dir/zoyya.db. It is made with
	// mode 0700 when it is missing.
	Dir string
	// Owner is the account that may own the files and folders besides root.
	// zoyyad runs as root and leaves it 0.
	Owner uint32
	// Retention is how long connections and questions are kept at first:
	// 0 means DefaultRetention; more than MaxRetention or less than 0 is
	// refused. SetRetention changes it while the store is open.
	Retention time.Duration
	// AuditKeep is how long audit rows are kept: 0 means AuditKeep; less is
	// refused.
	AuditKeep time.Duration
	// MaxBytes caps the size of the data: 0 means DefaultMaxBytes; less than
	// 0 is refused. Over it, Prune removes the oldest connections first; the
	// audit is bounded by its row count (AuditMaxRows), not by this cap.
	MaxBytes int64
	// MaxAuditRows bounds the audit: 0 means AuditMaxRows; less than
	// MinAuditRows is refused. Past it a prune removes the oldest rows (see
	// pruneAuditSize).
	MaxAuditRows int64
	// QueueSize is the number of connection rows that may wait for the
	// disk: 0 means DefaultQueueSize. A row that finds the queue full is
	// dropped and counted.
	QueueSize int
	// Anchor takes the head of the chain after each audit row. nil: none.
	Anchor Anchor
	// Now is the clock. nil means time.Now.
	Now func() time.Time
	// Warn writes one line to the daemon's log. nil writes nothing.
	Warn func(string)

	// For tests: the schema steps, a fault before a step of an audit write,
	// a call before each batch of connection rows is written, the deadline of
	// Close, and a call right after the state folder is made.
	migrations  []migration
	fault       func(step string) error
	beforeFlush func()
	closeWait   time.Duration
	folderMade  func()
	keepRows    int64 // 0 means AuditKeepRows
	// checkPage: rows Check reads in one transaction; 0 means
	// checkPageRows. betweenPages runs after each page of Check.
	checkPage    int
	betweenPages func()
	// elapsed is the time since Open on a monotonic clock; nil means a
	// reading of time.Since from Open.
	elapsed func() time.Duration
}

func (o Options) withDefaults() (Options, error) {
	switch {
	case o.Retention < 0 || o.Retention > MaxRetention:
		return o, fmt.Errorf("retention %v is outside 0 to %v", o.Retention, MaxRetention)
	case o.AuditKeep != 0 && o.AuditKeep < AuditKeep:
		return o, fmt.Errorf("the audit is kept at least %v, not %v", AuditKeep, o.AuditKeep)
	case o.MaxBytes < 0:
		return o, errors.New("the size cap is negative")
	case o.MaxAuditRows != 0 && o.MaxAuditRows < MinAuditRows:
		return o, fmt.Errorf("the audit holds at least %d rows, not %d", MinAuditRows, o.MaxAuditRows)
	case o.QueueSize < 0 || o.QueueSize > MaxQueueSize:
		return o, fmt.Errorf("queue size %d is outside 0 to %d", o.QueueSize, MaxQueueSize)
	}
	if o.Retention == 0 {
		o.Retention = DefaultRetention
	}
	if o.AuditKeep == 0 {
		o.AuditKeep = AuditKeep
	}
	if o.elapsed == nil {
		start := time.Now()
		o.elapsed = func() time.Duration { return time.Since(start) }
	}
	if o.keepRows == 0 {
		o.keepRows = AuditKeepRows
	}
	if o.MaxAuditRows == 0 {
		o.MaxAuditRows = AuditMaxRows
	}
	if o.checkPage == 0 {
		o.checkPage = checkPageRows
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.QueueSize == 0 {
		o.QueueSize = DefaultQueueSize
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.migrations == nil {
		o.migrations = migrations
	}
	if o.closeWait == 0 {
		o.closeWait = CloseWait
	}
	return o, nil
}

// Store is the open log. Its methods are safe for concurrent use.
type Store struct {
	opts Options
	dir  string
	path string
	w    *sql.DB // the one writer connection
	r    *sql.DB // read-only connections

	amu    sync.Mutex // orders audit rows; guards head
	head   Head
	closed atomic.Bool // set first by Close: no new write starts after it

	qmu     sync.RWMutex // guards qclosed against sends on the queue
	qclosed bool
	queue   chan Connection
	quit    chan struct{}
	flushed chan struct{}
	stats   stats
	// retention is how long Prune keeps connections and questions.
	retention atomic.Int64
	// opened is the wall clock at Open: with opts.elapsed it says where the
	// wall clock should be now.
	opened time.Time
	folds  map[foldKey]foldRow // owned by flushLoop
	// sockets links each UDP socket to its rows, for Silent.
	sockets socketRows
	pmu     sync.Mutex // guards last and skipping
	last    PruneState
	// skipping says the last prune skipped for the clock.
	skipping bool
	// copyErr is why Open could not remove a copy from before a
	// migration; nil: none is left.
	copyErr error
	// keptCopies are the copies of this version or a newer one, which Open
	// leaves: a downgrade keeps them.
	keptCopies []string
	// sizeAt is the time of the last prune for size; zero: none since Open.
	sizeAt time.Time
	// full: the last prune left the audit over its limit, because only
	// change rows inside the year were left to remove.
	full atomic.Bool
	// heavy: the accounts over their share of read rows while full.
	heavy atomic.Pointer[map[string]bool]
	// writes is the context of every connection write; Close cancels it
	// when it gives up on the disk.
	writes     context.Context
	stopWrites context.CancelFunc

	closeOnce sync.Once
	closeErr  error
}

type stats struct {
	dropped, invalid, failed, written, folded, pruned atomic.Uint64
}

// Open opens the log in o.Dir, made when it is missing, and brings its
// schema up to date. It refuses folders and files that fail the trust check
// (files.go), a file whose mode is not 0600, a folder that gives group or
// others any access, a database newer than this code, and an audit chain
// that does not check (a *ChainError, as Check gives).
func Open(ctx context.Context, o Options) (*Store, error) {
	o, err := o.withDefaults()
	if err != nil {
		return nil, err
	}
	root, dir, err := openFolder(o.Dir, o.Owner, o.folderMade)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	path := filepath.Join(dir, FileName)
	if err := checkFiles(root, o.Owner); err != nil {
		return nil, err
	}
	if err := createDatabase(root); err != nil {
		return nil, err
	}
	s := &Store{opts: o, dir: dir, path: path, opened: o.Now()}
	s.retention.Store(int64(o.Retention))
	if s.w, err = sql.Open("sqlite", dsn(path, false)); err != nil {
		return nil, err
	}
	s.w.SetMaxOpenConns(1)
	s.w.SetMaxIdleConns(1)
	s.w.SetConnMaxLifetime(0)
	fail := func(err error) (*Store, error) {
		_ = s.w.Close()
		if s.r != nil {
			_ = s.r.Close()
		}
		return nil, err
	}
	if err := migrate(ctx, s.w, root, o.migrations); err != nil {
		return fail(err)
	}
	// The -wal and -shm files exist now; SQLite made them with the mode of
	// the database. Check every file again.
	if err := checkFiles(root, o.Owner); err != nil {
		return fail(err)
	}
	if s.r, err = sql.Open("sqlite", dsn(path, true)); err != nil {
		return fail(err)
	}
	s.r.SetMaxOpenConns(4)
	if err := s.loadHead(ctx); err != nil {
		return fail(err)
	}
	// The whole chain, before any row is added to it: a log that does not
	// check stays shut.
	if _, err := s.Check(ctx); err != nil {
		return fail(err)
	}
	// The database is at this version and checks: a copy from before a
	// migration has done its job, and its connection rows must not outlive
	// the retention. A copy that does not go leaves the log usable; doctor
	// says so, and the next Open tries again.
	kept, err := removeOldCopies(root, o.migrations[len(o.migrations)-1].version)
	s.keptCopies = kept
	if err != nil {
		s.copyErr = err
		if o.Warn != nil {
			o.Warn(err.Error())
		}
	}
	if err := s.markInterrupted(ctx); err != nil {
		return fail(err)
	}
	s.queue = make(chan Connection, o.QueueSize)
	s.quit = make(chan struct{})
	s.flushed = make(chan struct{})
	s.writes, s.stopWrites = context.WithCancel(context.Background())
	go s.flushLoop()
	return s, nil
}

// Close writes the connection rows still queued, then closes the database.
// It waits CloseWait in all for those rows. When the disk does not take them
// by then, it stops the write under way, counts every row still queued as
// dropped, and returns an error matching ErrCloseTimeout without waiting
// more: the database closes when that write ends, and the process is meant
// to exit. Calls after the first return its result.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.qmu.Lock()
		s.qclosed = true
		s.qmu.Unlock()
		close(s.quit)
		wait := time.NewTimer(s.opts.closeWait)
		defer wait.Stop()
		select {
		case <-s.flushed:
		case <-wait.C:
			s.stopWrites()
			n := s.dropQueued()
			go func() {
				<-s.flushed
				s.closeFiles()
			}()
			s.closeErr = fmt.Errorf("%w: the connection rows waited %v for the disk; %d still queued were dropped",
				ErrCloseTimeout, s.opts.closeWait, n)
			return
		}
		s.stopWrites()
		s.closeErr = s.closeFiles()
	})
	return s.closeErr
}

// closeFiles closes the database.
func (s *Store) closeFiles() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// dropQueued takes every row still queued and counts it as dropped.
func (s *Store) dropQueued() uint64 {
	var n uint64
	for {
		select {
		case <-s.queue:
			n++
			s.stats.dropped.Add(1)
		default:
			return n
		}
	}
}

// Exists reports whether the log is in dir: the sign that zoyyad ran there
// before. Anything but a clear "no such file" counts as yes, so a doubt
// never makes a later start look like the first. Ask before Open, which
// makes the file.
func Exists(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, FileName))
	return !errors.Is(err, fs.ErrNotExist)
}

func (s *Store) now() string { return s.opts.Now().UTC().Format(timeFormat) }

// dsn is the driver's name for the database: a file URI with the settings
// every connection gets.
func dsn(path string, readOnly bool) string {
	q := url.Values{}
	q.Set("_defensive", "1")
	q.Set("_dqs", "0")
	q.Set("_busy_timeout", "2000")
	// temp_store=MEMORY: sorts and statement journals stay in memory, so
	// SQLite makes no temporary file outside the state folder.
	for _, p := range []string{"secure_delete=ON", "trusted_schema=OFF", "foreign_keys=ON", "temp_store=MEMORY"} {
		q.Add("_pragma", p)
	}
	if readOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("_auto_vacuum", "INCREMENTAL")
		q.Set("_txlock", "immediate")
		q.Add("_pragma", "journal_mode=WAL")
		// FULL: a commit is on disk when it returns, so an audit row is
		// never lost to a power cut after the change it records applied.
		q.Add("_pragma", "synchronous=FULL")
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	return u.String()
}

// OldCopyError is why Open could not remove a copy of the database from
// before a migration (zoyya.db-v<old>); nil when none is left. The next
// Open tries again.
func (s *Store) OldCopyError() error { return s.copyErr }

// KeptCopies names the copies of the database of this version or a newer
// one, which Open leaves as they are (a downgrade keeps them); nil: none.
func (s *Store) KeptCopies() []string { return s.keptCopies }
