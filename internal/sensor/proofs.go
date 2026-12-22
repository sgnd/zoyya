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
// It is safe for use by several goroutines. A nil *Proofs keeps nothing.
type Proofs struct {
	max int

	mu        sync.Mutex
	files     map[proofKey]*list.Element // of *proofEntry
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
}

// NewProofs makes a cache of at most max files.
func NewProofs(max int) *Proofs {
	return &Proofs{max: max, files: map[proofKey]*list.Element{}}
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
	p.files[k] = p.order.PushFront(&proofEntry{key: k, paths: []string{path}})
	if p.order.Len() > p.max {
		last := p.order.Back()
		delete(p.files, last.Value.(*proofEntry).key)
		p.order.Remove(last)
	}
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
