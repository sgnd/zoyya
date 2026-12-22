package linux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The SHA-256 of "abc", from FIPS 180-2, appendix B.1.
const abcSum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

var abcExe = sensor.Exe{Link: "/usr/bin/abc", File: sensor.FileID{Dev: 0x801, Ino: 7},
	Stamp: sensor.Stamp{Size: 3, Mtime: 100, Ctime: 200}, FSMagic: ext4Magic}

func keyOf(exe sensor.Exe) hashKey { return hashKey{file: exe.File, stamp: exe.Stamp} }

// fakeExe is an executable for hashing: its content, read in pieces of
// step bytes with a pause before each, and what stat says before and
// after the read.
type fakeExe struct {
	r      io.Reader
	step   int
	pause  time.Duration
	before hashKey
	after  hashKey // what stat says once Read has started
	magic  int64
	read   bool
	closed bool
}

func (f *fakeExe) stat() (hashKey, int64, error) {
	if f.read {
		return f.after, f.magic, nil
	}
	return f.before, f.magic, nil
}

func (f *fakeExe) Read(b []byte) (int, error) {
	f.read = true
	time.Sleep(f.pause)
	if f.step > 0 && len(b) > f.step {
		b = b[:f.step]
	}
	return f.r.Read(b)
}

func (f *fakeExe) Close() error { f.closed = true; return nil }

// opener opens the file new makes, and counts the opens.
type opener struct {
	opens atomic.Int32
	new   func() *fakeExe
	mu    sync.Mutex
	files []*fakeExe
}

func (o *opener) open(uint32) (hashFile, error) {
	o.opens.Add(1)
	f := o.new()
	o.mu.Lock()
	o.files = append(o.files, f)
	o.mu.Unlock()
	return f, nil
}

func abcFile() *fakeExe {
	return &fakeExe{r: bytes.NewReader([]byte("abc")), before: keyOf(abcExe), after: keyOf(abcExe), magic: ext4Magic}
}

// takeJob runs the one job queued, the way a worker would.
func takeJob(t *testing.T, h *hashes) {
	t.Helper()
	select {
	case j := <-h.jobs:
		h.do(context.Background(), j)
	default:
		t.Fatal("no file was handed to a worker")
	}
}

// A file is hashed once: until a worker has read it the program has no
// hash, then every event of a process that runs the same file finds it in
// the cache, and the file is not opened again. The file is closed.
func TestAHashIsCachedAndTheFileReadOnce(t *testing.T) {
	o := &opener{new: abcFile}
	h := newHashes(o.open)
	if got := h.of(42, abcExe); got != "" {
		t.Fatalf("before a worker read it: %q", got)
	}
	if got := h.of(43, abcExe); got != "" || len(h.jobs) != 1 {
		t.Fatalf("a second ask while it waits: %q, %d jobs; want one job", got, len(h.jobs))
	}
	takeJob(t, h)
	for _, pid := range []uint32{42, 44} {
		if got := h.of(pid, abcExe); got != abcSum {
			t.Fatalf("pid %d: %q, want %s", pid, got, abcSum)
		}
	}
	if n := o.opens.Load(); n != 1 || len(h.jobs) != 0 || !o.files[0].closed {
		t.Fatalf("%d opens, %d jobs, closed %v; want the file read once and closed", n, len(h.jobs), o.files[0].closed)
	}
	changed := abcExe
	changed.Stamp.Mtime++
	if got := h.of(42, changed); got != "" || len(h.jobs) != 1 {
		t.Fatalf("a file whose stamp changed: %q, %d jobs; want it read again", got, len(h.jobs))
	}
}

// A file gets no hash, and is never opened, on a file system not on the
// list (FUSE, NFS) or when it is over the size bound.
func TestNoHashForFUSEOrAFileOverTheSizeBound(t *testing.T) {
	const (
		fuseMagic = 0x65735546
		nfsMagic  = 0x6969
	)
	o := &opener{new: abcFile}
	h := newHashes(o.open)
	fuse := abcExe
	fuse.FSMagic = fuseMagic
	nfs := abcExe
	nfs.FSMagic = nfsMagic
	big := abcExe
	big.Stamp.Size = hashMaxSize + 1
	atBound := abcExe
	atBound.Stamp.Size = hashMaxSize
	for name, exe := range map[string]sensor.Exe{"FUSE": fuse, "NFS": nfs, "over the size bound": big} {
		if got := h.of(42, exe); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if len(h.jobs) != 0 || o.opens.Load() != 0 {
		t.Fatalf("%d jobs, %d opens; want none", len(h.jobs), o.opens.Load())
	}
	if h.of(42, atBound); len(h.jobs) != 1 {
		t.Fatal("a file at the size bound was not handed to a worker")
	}
}

// A read that passes the time bound gives no hash, and the cache keeps
// that for hashRetry, so the file is not read again at each event; after
// that, the next event asks again. A file that grows past the size bound
// while it is read keeps "no hash" past hashRetry.
func TestNoHashForAReadOverTheBounds(t *testing.T) {
	slow := func() *fakeExe {
		f := abcFile()
		f.r, f.step, f.pause = bytes.NewReader(make([]byte, 1000)), 1, 2*time.Millisecond
		return f
	}
	grown := func() *fakeExe {
		f := abcFile()
		f.r = bytes.NewReader(make([]byte, 64)) // its stamp said 3 bytes
		return f
	}
	for _, tt := range []struct {
		name    string
		new     func() *fakeExe
		maxSize int64
		maxTime time.Duration
		retried bool // asked again after hashRetry
	}{
		{"over the time bound", slow, hashMaxSize, 20 * time.Millisecond, true},
		{"past the size bound while read", grown, 16, hashMaxTime, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &opener{new: tt.new}
			h := newHashes(o.open)
			clock := time.Unix(1000, 0)
			h.now = func() time.Time { return clock }
			h.maxSize, h.maxTime = tt.maxSize, tt.maxTime
			h.of(42, abcExe)
			takeJob(t, h)
			clock = clock.Add(hashRetry - time.Second)
			if got := h.of(42, abcExe); got != "" || len(h.jobs) != 0 || o.opens.Load() != 1 {
				t.Fatalf("before the retry: %q, %d jobs, %d opens; want no hash, kept", got, len(h.jobs), o.opens.Load())
			}
			clock = clock.Add(time.Second)
			if got := h.of(42, abcExe); got != "" || (len(h.jobs) == 1) != tt.retried {
				t.Fatalf("at the retry: %q, %d jobs; want asked again %v", got, len(h.jobs), tt.retried)
			}
		})
	}
}

// When the process runs another file by the time it is opened, or the file
// changes while it is read, the worker keeps nothing: the next event asks
// again. A file that stat puts on FUSE is never read.
func TestAHashIsKeptOnlyForTheFileAskedFor(t *testing.T) {
	other := keyOf(abcExe)
	other.file.Ino++
	touched := keyOf(abcExe)
	touched.stamp.Ctime++
	for _, tt := range []struct {
		name   string
		new    func() *fakeExe
		opened bool
		read   bool
	}{
		{"another file", func() *fakeExe { f := abcFile(); f.before, f.after = other, other; return f }, true, false},
		{"now on FUSE", func() *fakeExe { f := abcFile(); f.magic = 0x65735546; return f }, true, false},
		{"changed while read", func() *fakeExe { f := abcFile(); f.after = touched; return f }, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &opener{new: tt.new}
			h := newHashes(o.open)
			h.of(42, abcExe)
			takeJob(t, h)
			if len(h.cache) != 0 {
				t.Fatalf("the cache keeps %d entries", len(h.cache))
			}
			if h.of(42, abcExe); len(h.jobs) != 1 {
				t.Fatal("the next event did not ask again")
			}
			if o.files[0].read != tt.read || !o.files[0].closed {
				t.Fatalf("read %v closed %v; want read %v and closed", o.files[0].read, o.files[0].closed, tt.read)
			}
		})
	}
}

// When the process ended before its file could be held, nothing is handed
// to a worker, and the next event asks again.
func TestAHashOfAProcessThatEndedIsAskedAgain(t *testing.T) {
	var opens atomic.Int32
	h := newHashes(func(uint32) (hashFile, error) {
		opens.Add(1)
		return nil, errors.New("no such process")
	})
	for range 2 {
		if got := h.of(42, abcExe); got != "" || len(h.jobs) != 0 || len(h.pending) != 0 {
			t.Fatalf("%q, %d jobs, %d pending", got, len(h.jobs), len(h.pending))
		}
	}
	if opens.Load() != 2 {
		t.Fatalf("%d opens, want 2", opens.Load())
	}
}

// The file a worker gets is the one held when the event came: a program
// that ends at once is still hashed.
func TestAProgramThatEndedIsStillHashed(t *testing.T) {
	o := &opener{new: abcFile}
	h := newHashes(o.open)
	h.of(42, abcExe)
	h.open = func(uint32) (hashFile, error) { return nil, errors.New("no such process") } // pid 42 ended
	takeJob(t, h)
	if got := h.of(43, abcExe); got != abcSum {
		t.Fatalf("%q, want %s", got, abcSum)
	}
}

// The cache holds at most max files and drops the one used least recently.
func TestTheHashCacheIsBounded(t *testing.T) {
	h := newHashes(nil)
	h.max = 2
	a, b, c := keyOf(abcExe), keyOf(abcExe), keyOf(abcExe)
	b.file.Ino, c.file.Ino = 8, 9
	h.put(a, "a", time.Time{})
	h.put(b, "b", time.Time{})
	exeA := abcExe
	if got := h.of(1, exeA); got != "a" { // a is now the most recent
		t.Fatalf("a: %q", got)
	}
	h.put(c, "c", time.Time{})
	if _, ok := h.cache[b]; ok || len(h.cache) != 2 {
		t.Fatalf("cache %v; want b dropped", h.cache)
	}
}

// A full queue gives no hash now, never waits, and lets go of the file.
func TestAFullQueueNeverWaits(t *testing.T) {
	o := &opener{new: abcFile}
	h := newHashes(o.open)
	h.jobs = make(chan hashJob, 1)
	first, second := abcExe, abcExe
	second.File.Ino = 8
	h.of(1, first)
	done := make(chan string)
	go func() { done <- h.of(2, second) }()
	select {
	case got := <-done:
		if got != "" || h.pending[keyOf(second)] || !o.files[1].closed || o.files[0].closed {
			t.Fatalf("%q, pending %v; want no hash, the second file let go", got, h.pending[keyOf(second)])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("of waited on a full queue")
	}
}

// The workers hash what they are handed and stop when ctx ends; a file
// still waiting then is let go, and so is a file held after that (a call
// of Socket while zoyyad stops).
func TestTheWorkersRunUntilTheirContextEnds(t *testing.T) {
	o := &opener{new: abcFile}
	h := newHashes(o.open)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		h.run(ctx, hashWorkers)
		close(stopped)
	}()
	h.of(42, abcExe)
	for deadline := time.Now().Add(5 * time.Second); h.of(42, abcExe) != abcSum; {
		if time.Now().After(deadline) {
			t.Fatal("no worker hashed the file")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the workers did not stop")
	}
	waiting := abcFile()
	h.jobs <- hashJob{key: keyOf(abcExe), file: waiting}
	h.run(ctx, hashWorkers) // ctx has ended: no worker takes it
	if !waiting.closed || len(h.jobs) != 0 {
		t.Fatalf("closed %v, %d jobs; want the waiting file let go", waiting.closed, len(h.jobs))
	}
	late := abcExe
	late.File.Ino = 8
	if got := h.of(43, late); got != "" || len(h.jobs) != 0 || !o.files[len(o.files)-1].closed {
		t.Fatalf("after the workers stopped: %q, %d jobs, last file closed %v; want it let go at once",
			got, len(h.jobs), o.files[len(o.files)-1].closed)
	}
}
