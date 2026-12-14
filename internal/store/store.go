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

	"github.com/sgnd/zoyya/internal/config"
)

// FileName is the database in the state folder.
const FileName = "zoyya.db"

// The defaults and bounds of Options.
const (
	DefaultRetention = 30 * 24 * time.Hour
	MaxRetention     = 365 * 24 * time.Hour
	// AuditKeep is how long audit rows are kept at least, whatever the
	// retention of the rest.
	AuditKeep        = 365 * 24 * time.Hour
	DefaultMaxBytes  = 1 << 30
	DefaultQueueSize = 4096
	MaxQueueSize     = 1 << 20
)

// timeFormat is how every time is stored: UTC, to the second.
const timeFormat = "2006-01-02T15:04:05Z"

// ErrClosed is the answer of a store that was closed.
var ErrClosed = errors.New("the log is closed")

// ErrFileMode is the refusal to open a database file or folder whose mode
// lets another account read it.
var ErrFileMode = errors.New("wrong file mode")

// Options make a Store.
type Options struct {
	// Dir is the state folder; the database is Dir/zoyya.db. It is made with
	// mode 0700 when it is missing.
	Dir string
	// Owner is the account that may own the files and folders besides root.
	// zoyyad runs as root and leaves it 0.
	Owner uint32
	// Retention is how long connections and questions are kept: 0 means
	// DefaultRetention; more than MaxRetention or less than 0 is refused.
	Retention time.Duration
	// AuditKeep is how long audit rows are kept: 0 means AuditKeep; less is
	// refused.
	AuditKeep time.Duration
	// MaxBytes caps the size of the data: 0 means DefaultMaxBytes; less than
	// 0 is refused. Over it, Prune removes the oldest connections first; the
	// audit is never removed for size.
	MaxBytes int64
	// QueueSize is the number of connection rows that may wait for the
	// disk: 0 means DefaultQueueSize. A row that finds the queue full is
	// dropped and counted.
	QueueSize int
	// Anchor takes the head of the chain after each audit row. nil: none.
	Anchor Anchor
	// Now is the clock. nil means time.Now.
	Now func() time.Time

	// For tests: the schema steps, a fault before a step of an audit write,
	// and a call before each batch of connection rows is written.
	migrations  []migration
	fault       func(step string) error
	beforeFlush func()
}

func (o Options) withDefaults() (Options, error) {
	switch {
	case o.Retention < 0 || o.Retention > MaxRetention:
		return o, fmt.Errorf("retention %v is outside 0 to %v", o.Retention, MaxRetention)
	case o.AuditKeep != 0 && o.AuditKeep < AuditKeep:
		return o, fmt.Errorf("the audit is kept at least %v, not %v", AuditKeep, o.AuditKeep)
	case o.MaxBytes < 0:
		return o, errors.New("the size cap is negative")
	case o.QueueSize < 0 || o.QueueSize > MaxQueueSize:
		return o, fmt.Errorf("queue size %d is outside 0 to %d", o.QueueSize, MaxQueueSize)
	}
	if o.Retention == 0 {
		o.Retention = DefaultRetention
	}
	if o.AuditKeep == 0 {
		o.AuditKeep = AuditKeep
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
	return o, nil
}

// Store is the open log. Its methods are safe for concurrent use.
type Store struct {
	opts Options
	dir  string
	path string
	w    *sql.DB // the one writer connection
	r    *sql.DB // read-only connections

	amu    sync.Mutex // orders audit rows; guards head and closed
	head   Head
	closed bool

	qmu     sync.RWMutex // guards qclosed against sends on the queue
	qclosed bool
	queue   chan Connection
	quit    chan struct{}
	flushed chan struct{}
	stats   stats

	closeOnce sync.Once
	closeErr  error
}

type stats struct {
	dropped, invalid, failed, written atomic.Uint64
}

// Open opens the log in o.Dir, made when it is missing, and brings its
// schema up to date. It refuses files and folders that fail the trust check
// or whose mode is not 0600 (files) or 0700 (the folder), and a database
// newer than this code.
func Open(ctx context.Context, o Options) (*Store, error) {
	o, err := o.withDefaults()
	if err != nil {
		return nil, err
	}
	dir, err := prepareDir(o.Dir, o.Owner)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	if err := checkFiles(dir, o.Owner); err != nil {
		return nil, err
	}
	if err := createFile(dir); err != nil {
		return nil, err
	}
	s := &Store{opts: o, dir: dir, path: path}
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
	if err := migrate(ctx, s.w, path, o.migrations); err != nil {
		return fail(err)
	}
	// The -wal and -shm files exist now; SQLite made them with the mode of
	// the database. Check all three again.
	if err := checkFiles(dir, o.Owner); err != nil {
		return fail(err)
	}
	if s.r, err = sql.Open("sqlite", dsn(path, true)); err != nil {
		return fail(err)
	}
	s.r.SetMaxOpenConns(4)
	if err := s.loadHead(ctx); err != nil {
		return fail(err)
	}
	s.queue = make(chan Connection, o.QueueSize)
	s.quit = make(chan struct{})
	s.flushed = make(chan struct{})
	go s.flushLoop()
	return s, nil
}

// Close writes the connection rows still queued, then closes the database.
// Calls after the first return its result.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.qmu.Lock()
		s.qclosed = true
		s.qmu.Unlock()
		close(s.quit)
		<-s.flushed
		s.amu.Lock()
		s.closed = true
		s.amu.Unlock()
		s.closeErr = errors.Join(s.r.Close(), s.w.Close())
	})
	return s.closeErr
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
	for _, p := range []string{"secure_delete=ON", "trusted_schema=OFF", "foreign_keys=ON"} {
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

// prepareDir checks the state folder and the folders above it, makes it
// with mode 0700 when it is missing, and refuses it when group or others
// have any access.
func prepareDir(dir string, owner uint32) (string, error) {
	d, err := config.TrustFolder(dir, owner)
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := config.TrustFolder(filepath.Dir(d), owner); err != nil {
			return "", err
		}
		if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		d, err = config.TrustFolder(dir, owner)
	}
	if err != nil {
		return "", err
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: %w: mode %04o, want 0700", d, ErrFileMode, fi.Mode().Perm())
	}
	return d, nil
}

// checkFiles checks the database and its -wal and -shm files, those that
// exist: a regular file, no link, owned by root or owner, mode 0600.
func checkFiles(dir string, owner uint32) error {
	for _, name := range []string{FileName, FileName + "-wal", FileName + "-shm"} {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return &config.TrustError{Path: p, Why: "is not a regular file"}
		}
		uid, err := ownerOf(fi)
		if err != nil {
			return err
		}
		if uid != 0 && uid != owner {
			return &config.TrustError{Path: p, Why: fmt.Sprintf("is owned by account %d, not root", uid)}
		}
		if fi.Mode().Perm() != 0o600 {
			return fmt.Errorf("%s: %w: mode %04o, want 0600", p, ErrFileMode, fi.Mode().Perm())
		}
	}
	return nil
}

// createFile makes an empty database file with mode 0600 when there is
// none, so SQLite never makes it with the process's umask.
func createFile(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(FileName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
