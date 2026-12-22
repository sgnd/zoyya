package linux

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The bounds of hashing. Past any of them a program has no hash: a rule
// pinned to a hash then denies or asks by its path alone, and never allows.
const (
	hashMaxSize   = 256 << 20        // bytes per file
	hashMaxTime   = 10 * time.Second // per file
	hashWorkers   = 2
	hashCacheSize = 65_536 // files
	// hashQueue is how many files may wait for a worker. When it is full, a
	// file gets no hash now and is asked for again at its next event.
	hashQueue = 256
)

// The file systems whose files are hashed: local ones, where the bytes a
// reader gets are the bytes the kernel ran. FUSE and network file systems
// are not on the list: their server can give a reader other bytes.
const (
	ext4Magic     = 0xef53 // also ext2 and ext3
	xfsMagic      = 0x58465342
	f2fsMagic     = 0xf2f52010
	squashfsMagic = 0x73717368
	tmpfsMagic    = 0x01021994
)

var hashedFS = map[int64]bool{
	ext4Magic: true, xfsMagic: true, btrfsMagic: true, f2fsMagic: true,
	squashfsMagic: true, overlayfsMagic: true, tmpfsMagic: true,
}

// hashKey is one version of one file: a file whose stamp changed may have
// other content, and gets a hash of its own.
type hashKey struct {
	file  sensor.FileID
	stamp sensor.Stamp
}

// hashFile is the executable of a process, opened for hashing.
type hashFile interface {
	// stat is the file's identity and stamp now, and its file system.
	stat() (hashKey, int64, error)
	// Read reads the file. hashes calls it only after stat named the file
	// it wants, on a file system on the list.
	io.Reader
	Close() error
}

// hashOpener opens the executable of pid. It must not wait on the file's
// file system: the file it gives holds the executable without reading it.
type hashOpener func(pid uint32) (hashFile, error)

// hashes is the SHA-256 of executables, off the decision path: of never
// waits for a hash, it opens the file and hands it to a worker, and
// answers "" until the hash is in the cache. Since the worker gets the
// open file, a program that ends at once is still hashed. It is safe for
// use by several goroutines.
type hashes struct {
	open    hashOpener
	maxSize int64
	maxTime time.Duration
	max     int // entries in the cache
	jobs    chan hashJob

	mu      sync.Mutex
	cache   map[hashKey]*list.Element // of *hashEntry
	order   list.List                 // the most recently used at the front
	pending map[hashKey]bool          // in jobs or with a worker
}

type hashJob struct {
	key  hashKey
	file hashFile // the worker closes it
}

// hashEntry is a file's hash, or "" when the file gets none: it was read
// past a bound. It is kept, so the file is not read again on each event.
type hashEntry struct {
	key hashKey
	sum string
}

func newHashes(open hashOpener) *hashes {
	return &hashes{open: open, maxSize: hashMaxSize, maxTime: hashMaxTime, max: hashCacheSize,
		jobs: make(chan hashJob, hashQueue), cache: map[hashKey]*list.Element{}, pending: map[hashKey]bool{}}
}

// of is the hash of exe, the executable of pid, in hex, or "" when it is
// not known yet or will not be: a file on a file system not on the list,
// over the size bound, or that a worker read past a bound. A file not in
// the cache is opened and handed to a worker, unless the queue is full.
func (h *hashes) of(pid uint32, exe sensor.Exe) string {
	if !hashedFS[exe.FSMagic] || exe.Stamp.Size < 0 || exe.Stamp.Size > h.maxSize {
		return ""
	}
	k := hashKey{file: exe.File, stamp: exe.Stamp}
	if sum, known := h.cached(k); known {
		return sum
	}
	f, err := h.open(pid)
	if err != nil {
		return "" // the process ended: its next event asks again
	}
	if !h.hand(hashJob{key: k, file: f}) {
		_ = f.Close() // the file was only held, not read
	}
	return ""
}

// cached is the hash of k from the cache, and whether k needs no worker:
// it is in the cache, or a worker has it already.
func (h *hashes) cached(k hashKey) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if el, ok := h.cache[k]; ok {
		h.order.MoveToFront(el)
		return el.Value.(*hashEntry).sum, true
	}
	return "", h.pending[k]
}

// hand gives j to a worker, unless a worker has its file already or the
// queue is full.
func (h *hashes) hand(j hashJob) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending[j.key] {
		return false
	}
	select {
	case h.jobs <- j:
		h.pending[j.key] = true
		return true
	default:
		return false
	}
}

// run hashes the files handed to it, with workers goroutines, until ctx
// ends, and returns when every worker has stopped, with the files still
// waiting closed.
func (h *hashes) run(ctx context.Context, workers int) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-h.jobs:
					h.do(ctx, j)
				}
			}
		})
	}
	wg.Wait()
	for {
		select {
		case j := <-h.jobs:
			_ = j.file.Close()
		default:
			return
		}
	}
}

// do hashes the file of j and keeps the result, when there is one to keep.
func (h *hashes) do(ctx context.Context, j hashJob) {
	sum, err := h.sum(ctx, j)
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pending, j.key)
	if err == nil || errors.Is(err, errPastBound) {
		h.put(j.key, sum)
	}
}

var (
	// errPastBound: the file was read past the size or time bound. It gets
	// no hash, and the cache keeps that.
	errPastBound = errors.New("the file is past a bound of hashing")
	// errNotThatFile: the process runs another file now, or the file changed
	// while it was read. Nothing is kept; the next event asks again.
	errNotThatFile = errors.New("not the file asked for")
)

// sum reads the file of j to its end, hashes it, and closes it. The time
// bound is checked between reads: a read the file system holds up keeps
// its worker until it returns.
func (h *hashes) sum(ctx context.Context, j hashJob) (string, error) {
	f := j.file
	defer f.Close()
	if err := h.isFile(f, j.key); err != nil {
		return "", err
	}
	bounded, cancel := context.WithTimeout(ctx, h.maxTime)
	defer cancel()
	d := sha256.New()
	buf := make([]byte, 1<<20)
	var n int64
	for {
		if err := bounded.Err(); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err() // zoyyad stops: not the file's fault
			}
			return "", errPastBound
		}
		m, rerr := f.Read(buf)
		d.Write(buf[:m])
		if n += int64(m); n > h.maxSize {
			return "", errPastBound
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	if err := h.isFile(f, j.key); err != nil {
		return "", err
	}
	return hex.EncodeToString(d.Sum(nil)), nil
}

// isFile tells whether f is the file of key, on a file system on the list.
func (h *hashes) isFile(f hashFile, key hashKey) error {
	k, magic, err := f.stat()
	switch {
	case err != nil:
		return err
	case k != key || !hashedFS[magic]:
		return errNotThatFile
	}
	return nil
}

// put keeps sum for key, and drops the file used least recently when the
// cache is full. The caller holds mu.
func (h *hashes) put(key hashKey, sum string) {
	if el, ok := h.cache[key]; ok {
		el.Value.(*hashEntry).sum = sum
		h.order.MoveToFront(el)
		return
	}
	h.cache[key] = h.order.PushFront(&hashEntry{key: key, sum: sum})
	for len(h.cache) > h.max {
		last := h.order.Back()
		delete(h.cache, last.Value.(*hashEntry).key)
		h.order.Remove(last)
	}
}
