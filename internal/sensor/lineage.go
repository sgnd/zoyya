package sensor

import "container/list"

// MaxParents is how many parents a connection gets: the engine counts only
// the first 64.
const MaxParents = 64

// LineageSize is how many processes the sensor's lineage holds.
const LineageSize = 65_536

// Parent is one process above the process of a connection.
type Parent struct {
	Process ProcessKey
	Program Program
	Comm    string // the name it gave itself: shown, never matched
}

// Lineage records who started whom, from the fork and exec records of the
// kernel and from /proc at start. It keys each process by its PID and its
// start in clock ticks, never by PID alone, so a reused PID inherits no
// parents. It holds at most max processes and drops the one used least
// recently; a chain that meets a dropped process is cut, and its parents
// are not known.
//
// A process keeps its entry after it ends, so a program that daemonises (a
// double fork) still has the process that forked it. Lineage is not safe
// for use by several goroutines: the sensor's reader owns it.
type Lineage struct {
	max     int
	entries map[lineKey]*list.Element
	order   list.List // of *lineEntry; the most recently used at the front
	// epoch counts the losses of process records. An entry last written
	// before the latest loss may hold a program its process no longer runs.
	epoch uint64
}

// lineKey is a process key at the precision /proc gives: the start in
// clock ticks. The processes read from /proc at start have no other.
type lineKey struct {
	pid   uint32
	ticks uint64
}

func keyOf(p ProcessKey) lineKey { return lineKey{pid: p.PID, ticks: startTicks(p.Start)} }

// lineLink is what an entry knows of the process above it.
type lineLink uint8

const (
	// linkCut: the process above is not known. A process read from /proc
	// at start has only its parent of now, which may be the process that
	// took it over after its first parent ended.
	linkCut lineLink = iota
	// linkKnown: parent is the process that forked this one.
	linkKnown
	// linkTop: nothing stands above: the first process of the system, or
	// kthreadd.
	linkTop
)

type lineEntry struct {
	key     lineKey
	process ProcessKey
	parent  lineKey
	link    lineLink
	program Program
	comm    string
	epoch   uint64 // the lineage's epoch when program was written
}

// programNow is the program of e, or not known when a process record was
// lost since it was written.
func (l *Lineage) programNow(e *lineEntry) Program {
	if e.epoch != l.epoch {
		return Program{Why: WhyRecordLost}
	}
	return e.program
}

// NewLineage makes a lineage of at most max processes.
func NewLineage(max int) *Lineage {
	return &Lineage{max: max, entries: map[lineKey]*list.Element{}}
}

// Len is the number of processes held.
func (l *Lineage) Len() int { return len(l.entries) }

func (l *Lineage) get(k lineKey) *lineEntry {
	el, ok := l.entries[k]
	if !ok {
		return nil
	}
	l.order.MoveToFront(el)
	return el.Value.(*lineEntry)
}

func (l *Lineage) add(e *lineEntry) {
	l.entries[e.key] = l.order.PushFront(e)
	for len(l.entries) > l.max {
		last := l.order.Back()
		delete(l.entries, last.Value.(*lineEntry).key)
		l.order.Remove(last)
	}
}

// Seed records a process that ran before the sensor started, with the
// program proven from /proc. Its parent is not known, unless top tells that
// nothing stands above it. A process recorded already keeps what it has.
func (l *Lineage) Seed(p ProcessKey, prog Program, comm string, top bool) {
	if l.get(keyOf(p)) != nil {
		return
	}
	e := &lineEntry{key: keyOf(p), process: p, program: prog, comm: comm, epoch: l.epoch}
	if top {
		e.link = linkTop
	}
	l.add(e)
}

// Fork records that parent forked child. Until it runs exec, the child runs
// its parent's program; a parent the lineage does not hold gives a child
// whose program is not known. The kernel writes the fork record before
// any exec record of the child, so a fork replaces what the lineage held
// for the child: the seed's reading, or a process that had the same PID
// and start tick.
func (l *Lineage) Fork(child, parent ProcessKey) {
	ce := l.get(keyOf(child))
	if ce == nil {
		ce = &lineEntry{key: keyOf(child)}
		l.add(ce)
	}
	*ce = lineEntry{key: keyOf(child), process: child, parent: keyOf(parent), link: linkKnown, epoch: l.epoch}
	if pe := l.get(keyOf(parent)); pe != nil {
		ce.program, ce.comm = l.programNow(pe), pe.comm
	}
}

// Exec records the program p runs after an exec. A process with no entry
// gets one whose parent is not known.
func (l *Lineage) Exec(p ProcessKey, prog Program, comm string) {
	e := l.get(keyOf(p))
	if e == nil {
		e = &lineEntry{key: keyOf(p), process: p}
		l.add(e)
	}
	e.program, e.comm, e.epoch = prog, comm, l.epoch
}

// Forget is called when a process record was lost. Any process may have run
// an exec whose record was the lost one, so every program the lineage holds
// becomes not known, until a later exec record of that process proves it
// again. A lost fork record needs nothing more: the process has no entry,
// and its chain is cut. Forget takes constant time: it starts a new epoch,
// and an entry of an older epoch reads as not known.
func (l *Lineage) Forget() { l.epoch++ }

// Parents are the processes above p, the nearest first, and whether they
// are the whole chain: false when the chain meets a process that is not
// held or whose parent is not known, or holds more than MaxParents.
func (l *Lineage) Parents(p ProcessKey) ([]Parent, bool) {
	var ps []Parent
	e := l.get(keyOf(p))
	for e != nil {
		switch e.link {
		case linkTop:
			return ps, true
		case linkCut:
			return ps, false
		}
		if len(ps) == MaxParents {
			return ps, false
		}
		e = l.get(e.parent)
		if e != nil {
			ps = append(ps, Parent{Process: e.process, Program: l.programNow(e), Comm: e.comm})
		}
	}
	return ps, false
}
