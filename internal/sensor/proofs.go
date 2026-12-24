package sensor

import (
	"container/list"
	"slices"
	"strings"
	"sync"
)

// The bounds of the proof cache: how many files it holds, and how many
// paths for each.
const (
	ProofFiles = 65_536
	proofPaths = 4
)

// deletedSuffix is what the kernel puts after the link of a file that the
// name it was run by no longer leads to.
const deletedSuffix = " (deleted)"

// Proofs remembers the host paths at which each file was proven, so that a
// program whose file is replaced while it runs, as a package upgrade
// replaces /usr/bin/firefox, keeps the path it was proven at: its link then
// reads "/usr/bin/firefox (deleted)", and that path names the new file.
//
// A file is known by its device, inode, size and birth time. The birth time
// is set once, when the inode is made, and a running program holds its
// file, so its inode number cannot pass to another file while it runs; a
// later file with that number has another birth time. Where the file
// system keeps no birth time, nothing is kept and the exception does not
// apply. The cache lives in memory: after a restart of zoyyad, a program
// running a replaced file is unknown until it restarts.
//
// It also names a program that ended before /proc could be read
// (exited): see exited.
//
// It is safe for use by several goroutines. A nil *Proofs keeps nothing.
type Proofs struct {
	max int
	// now is the time since boot in ns, on the clock of a process's start
	// time (CLOCK_BOOTTIME); nil proves no program that ended.
	now func() uint64

	mu        sync.Mutex
	files     map[proofKey]*list.Element // of *proofEntry
	byFile    map[FileID][]*list.Element // the same entries, by device and inode
	order     list.List                  // the most recently used at the front
	notProven uint64                     // replaced files that were not proven before
	noBirth   uint64                     // replaced files with no birth time
}

type proofKey struct {
	file        FileID
	size, birth int64
}

type proofEntry struct {
	key   proofKey
	paths []string // the most recent last
	// proven is a time, in ns since boot, at which this file existed: read
	// after its first proof. 0 when now is nil.
	proven uint64
}

// NewProofs makes a cache of at most max files. now is the time since boot
// in ns (CLOCK_BOOTTIME), the clock of process start times; nil keeps the
// cache from proving programs that ended.
func NewProofs(max int, now func() uint64) *Proofs {
	return &Proofs{max: max, now: now, files: map[proofKey]*list.Element{}, byFile: map[FileID][]*list.Element{}}
}

func proofKeyOf(exe Exe) proofKey {
	return proofKey{file: exe.File, size: exe.Stamp.Size, birth: exe.Birth}
}

// add notes that exe was proven at path.
func (p *Proofs) add(exe Exe, path string) {
	if p == nil || !exe.HasBirth {
		return
	}
	k := proofKeyOf(exe)
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.files[k]; ok {
		e := el.Value.(*proofEntry)
		if i := slices.Index(e.paths, path); i >= 0 {
			e.paths = slices.Delete(e.paths, i, i+1)
		} else if len(e.paths) == proofPaths {
			e.paths = slices.Delete(e.paths, 0, 1)
		}
		e.paths = append(e.paths, path)
		p.order.MoveToFront(el)
		return
	}
	e := &proofEntry{key: k, paths: []string{path}}
	if p.now != nil {
		e.proven = p.now()
	}
	el := p.order.PushFront(e)
	p.files[k] = el
	p.byFile[k.file] = append(p.byFile[k.file], el)
	if p.order.Len() > p.max {
		last := p.order.Back()
		lk := last.Value.(*proofEntry).key
		delete(p.files, lk)
		p.byFile[lk.file] = slices.DeleteFunc(p.byFile[lk.file], func(x *list.Element) bool { return x == last })
		if len(p.byFile[lk.file]) == 0 {
			delete(p.byFile, lk.file)
		}
		p.order.Remove(last)
	}
}

// exited is the path of the file the kernel recorded for a process that
// /proc can no longer show (it ended, ran exec again, or its PID is
// another process's), or "" when it cannot be proven. It needs no /proc:
//
//   - the kernel recorded the file the process ran (file), on the clock of
//     its start (start, ns since boot), and its exec came after its start;
//   - an entry of this cache proved a file with that device and inode at a
//     host path, and the file existed at a time no later than that start;
//   - a path of that entry, looked up now (look), is still a file with that
//     device, inode, size and birth time.
//
// A file with one birth time is one inode for its whole life, so the
// inode the kernel recorded at the exec, between the proof and now, is
// that file: an inode number freed and given to a new file before the
// proof gives the new file another birth time, and one freed after the
// proof cannot be, since the file is at the path now. Without a birth time
// nothing is proven.
func (p *Proofs) exited(file FileID, start uint64, look func(string) (HostFile, error)) string {
	if p == nil || p.now == nil {
		return ""
	}
	type candidate struct {
		key  proofKey
		path string
	}
	var cands []candidate
	p.mu.Lock()
	for _, el := range p.byFile[file] {
		e := el.Value.(*proofEntry)
		if e.proven == 0 || e.proven > start {
			continue
		}
		for _, path := range e.paths {
			cands = append(cands, candidate{e.key, path})
		}
	}
	p.mu.Unlock()
	// The look-ups run outside the lock: they touch the file system.
	for _, c := range cands {
		f, err := look(c.path)
		if err == nil && f.HasBirth && f.File == c.key.file && f.Size == c.key.size && f.Birth == c.key.birth {
			return c.path
		}
	}
	return ""
}

// replaced is the path at which exe was proven before its name came to
// lead to another file: its link ends in " (deleted)", and without that
// end it is a path this same file was proven at. "" when it is not.
func (p *Proofs) replaced(exe Exe) string {
	path, deleted := strings.CutSuffix(exe.Link, deletedSuffix)
	if p == nil || !deleted {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !exe.HasBirth {
		p.noBirth++
		return ""
	}
	if el, ok := p.files[proofKeyOf(exe)]; ok && slices.Contains(el.Value.(*proofEntry).paths, path) {
		p.order.MoveToFront(el)
		return path
	}
	p.notProven++
	return ""
}

// Counts are how many times a program whose file was replaced or deleted
// while it ran stayed unknown: because that file was not proven before
// (zoyyad started after the change, or the file was never at a host path),
// and because its file system keeps no birth time.
func (p *Proofs) Counts() (notProven, noBirth uint64) {
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.notProven, p.noBirth
}
