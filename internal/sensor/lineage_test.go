package sensor

import (
	"fmt"
	"testing"
)

// proc is a process key that starts at tick ticks.
func proc(pid uint32, ticks uint64) ProcessKey { return ProcessKey{PID: pid, Start: ticks * TickNS} }

func proven(path string) Program { return Program{Path: path, Shown: path, Why: WhyProven} }

// paths are the shown texts of parents, for a short failure message.
func paths(ps []Parent) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Program.Display(p.Comm))
	}
	return out
}

func wantParents(t *testing.T, l *Lineage, p ProcessKey, want []string, known bool) {
	t.Helper()
	ps, k := l.Parents(p)
	if fmt.Sprint(paths(ps)) != fmt.Sprint(want) || k != known {
		t.Fatalf("parents %q known %v, want %q known %v", paths(ps), k, want, known)
	}
}

// The first process forks a child that runs git, and git forks a child that
// runs curl: curl's parents are git, then the first process, each with the
// program of its last exec, and the chain is whole.
func TestLineageFollowsForksToTheFirstProcess(t *testing.T) {
	l := NewLineage(16)
	initp, sh, curl := proc(1, 2), proc(100, 500), proc(101, 600)
	l.Seed(initp, proven("/usr/lib/systemd/systemd"), "systemd", true)
	l.Fork(sh, initp)
	l.Exec(sh, proven("/usr/bin/git"), "git")
	l.Fork(curl, sh)
	l.Exec(curl, proven("/usr/bin/curl"), "curl")
	wantParents(t, l, curl, []string{"/usr/bin/git", "/usr/lib/systemd/systemd"}, true)
	wantParents(t, l, initp, nil, true)
}

// A forked child runs its parent's program until it runs exec.
func TestAForkedChildRunsItsParentsProgram(t *testing.T) {
	l := NewLineage(16)
	initp, sh, sub, leaf := proc(1, 2), proc(100, 500), proc(101, 600), proc(102, 700)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(sh, initp)
	l.Exec(sh, proven("/bin/sh"), "sh")
	l.Fork(sub, sh) // a subshell: no exec
	l.Fork(leaf, sub)
	wantParents(t, l, leaf, []string{"/bin/sh", "/bin/sh", "/sbin/init"}, true)
}

// A program that daemonises forks a child, the child forks again and ends:
// the grandchild still has the process that forked it, and that one's
// parent, because an entry stays after its process ends.
func TestADaemonisedChildKeepsItsParent(t *testing.T) {
	l := NewLineage(16)
	initp, git, mid, daemon := proc(1, 2), proc(100, 500), proc(101, 600), proc(102, 601)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(git, initp)
	l.Exec(git, proven("/usr/bin/git"), "git")
	l.Fork(mid, git)
	l.Fork(daemon, mid)
	// mid ends, and the kernel hands daemon to the first process; the
	// lineage keeps who forked it.
	l.Exec(daemon, proven("/usr/bin/ssh"), "ssh")
	wantParents(t, l, daemon, []string{"/usr/bin/git", "/usr/bin/git", "/sbin/init"}, true)
}

// A process that ran before the sensor started has only its parent of now,
// which may have taken it over: its parent is not known, and the chain of
// every process below it ends there.
func TestAProcessOlderThanTheSensorEndsTheChain(t *testing.T) {
	l := NewLineage(16)
	bash, curl := proc(200, 50), proc(300, 900)
	l.Seed(bash, proven("/usr/bin/bash"), "bash", false)
	l.Fork(curl, bash)
	l.Exec(curl, proven("/usr/bin/curl"), "curl")
	wantParents(t, l, curl, []string{"/usr/bin/bash"}, false)
	wantParents(t, l, bash, nil, false)
}

// A parent whose proof failed is in the chain as unknown, without a path.
func TestAParentWithoutAProofHasNoPath(t *testing.T) {
	l := NewLineage(16)
	initp, fake, curl := proc(1, 2), proc(100, 500), proc(101, 600)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(fake, initp)
	l.Exec(fake, Program{Shown: "/usr/bin/git", Why: WhyNotOnHost}, "git")
	l.Fork(curl, fake)
	l.Exec(curl, proven("/usr/bin/curl"), "curl")
	ps, known := l.Parents(curl)
	if !known || len(ps) != 2 || ps[0].Program.Path != "" || ps[0].Program.Why != WhyNotOnHost || ps[0].Process != fake {
		t.Fatalf("parents %+v known %v; want the fake git first, without a path", ps, known)
	}
}

// When the lineage is full it drops the process used least recently; a
// chain that meets it is cut, so its parents are not known.
func TestAnEvictedParentMakesTheParentsNotKnown(t *testing.T) {
	l := NewLineage(3)
	initp, a, b, c := proc(1, 2), proc(10, 100), proc(11, 200), proc(12, 300)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(a, initp)
	l.Fork(b, a)
	l.Fork(c, b) // the fourth entry: init, used least recently, goes
	if l.Len() != 3 {
		t.Fatalf("%d entries held, want 3", l.Len())
	}
	wantParents(t, l, c, []string{"/sbin/init", "/sbin/init"}, false)
}

// A PID used again by a process that started later is another process: it
// gets neither the parents nor the program of the first.
func TestAReusedPIDInheritsNoParents(t *testing.T) {
	l := NewLineage(16)
	initp, git, first := proc(1, 2), proc(100, 500), proc(4242, 600)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(git, initp)
	l.Exec(git, proven("/usr/bin/git"), "git")
	l.Fork(first, git)
	reused := proc(4242, 9000)
	wantParents(t, l, reused, nil, false)
	l.Exec(reused, proven("/usr/bin/nc"), "nc")
	wantParents(t, l, reused, nil, false)
	wantParents(t, l, first, []string{"/usr/bin/git", "/sbin/init"}, true)
}

// A fork whose parent the lineage does not hold gives a child whose chain
// is cut at once.
func TestAForkFromAnUnknownParentIsCut(t *testing.T) {
	l := NewLineage(16)
	child := proc(50, 70)
	l.Fork(child, proc(49, 60))
	wantParents(t, l, child, nil, false)
}

// A fork record read after the seed already read the child gives the child
// its known parent and that parent's program, until the exec record that
// follows it on the ring. A later seed never overwrites.
func TestAForkAfterTheSeedReplacesTheSeededEntry(t *testing.T) {
	l := NewLineage(16)
	initp, child, grandchild := proc(1, 2), proc(77, 80), proc(78, 90)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Seed(child, proven("/usr/bin/curl"), "curl", false)
	l.Fork(child, initp)
	l.Fork(grandchild, child)
	wantParents(t, l, grandchild, []string{"/sbin/init", "/sbin/init"}, true)
	l.Exec(child, proven("/usr/bin/curl"), "curl")
	l.Seed(child, proven("/usr/bin/other"), "other", true)
	wantParents(t, l, grandchild, []string{"/usr/bin/curl", "/sbin/init"}, true)
}

// A process with the PID and start tick of one that ended gets nothing of
// it at its fork: not its parent, not its program.
func TestAForkReplacesAnEntryWithTheSameKey(t *testing.T) {
	l := NewLineage(16)
	initp, git, old := proc(1, 2), proc(100, 500), proc(4242, 600)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Seed(git, proven("/usr/bin/git"), "git", false)
	l.Fork(old, git)
	l.Exec(old, proven("/usr/bin/ssh"), "ssh")
	l.Fork(old, initp) // a new process, same PID, same tick
	child := proc(5000, 700)
	l.Fork(child, old)
	wantParents(t, l, child, []string{"/sbin/init", "/sbin/init"}, true)
}

// After a lost process record, every program the lineage holds becomes
// not known: any process may have run the exec whose record was lost. Here
// P was proven as git at its exec, then ran another exec whose record was
// lost, then forked Q: Q's parent P is not known, although P's last record
// was an exec. A forked child of a process held before the loss gets the
// same. A later exec record proves P again.
func TestForgetMakesEveryProgramNotKnown(t *testing.T) {
	l := NewLineage(16)
	initp, p, q, r := proc(1, 2), proc(100, 500), proc(101, 600), proc(102, 700)
	l.Seed(initp, proven("/sbin/init"), "init", true)
	l.Fork(p, initp)
	l.Exec(p, proven("/usr/bin/git"), "git")
	// p's next exec record is lost.
	l.Forget()
	l.Fork(q, p)
	ps, known := l.Parents(q)
	if !known || len(ps) != 2 || ps[0].Process != p || ps[0].Program.Path != "" || ps[0].Program.Why != WhyRecordLost ||
		ps[1].Program.Why != WhyRecordLost {
		t.Fatalf("parents %+v known %v; want p and init not known", ps, known)
	}
	l.Exec(p, proven("/usr/bin/ssh"), "ssh")
	l.Fork(r, p)
	ps, _ = l.Parents(r)
	if len(ps) != 2 || ps[0].Program.Path != "/usr/bin/ssh" || ps[1].Program.Why != WhyRecordLost {
		t.Fatalf("parents %+v; want p proven again by its exec, init still not known", ps)
	}
	// q was forked after the loss from p, which was not known then: q stays
	// not known, also as a parent.
	l.Fork(proc(103, 800), q)
	if ps, _ := l.Parents(proc(103, 800)); ps[0].Program.Why != WhyRecordLost {
		t.Fatalf("parents %+v; want q not known", ps)
	}
}

// A chain longer than the engine counts gives the first MaxParents, and
// says the chain is not whole.
func TestAChainLongerThanMaxParentsIsNotWhole(t *testing.T) {
	l := NewLineage(MaxParents + 10)
	prev := proc(1, 1)
	l.Seed(prev, proven("/sbin/init"), "init", true)
	for i := range MaxParents + 2 {
		p := proc(uint32(i+2), uint64(i+2))
		l.Fork(p, prev)
		prev = p
	}
	ps, known := l.Parents(prev)
	if len(ps) != MaxParents || known {
		t.Fatalf("%d parents known %v, want %d and not known", len(ps), known, MaxParents)
	}
	l = NewLineage(MaxParents + 10)
	prev = proc(1, 1)
	l.Seed(prev, proven("/sbin/init"), "init", true)
	for i := range MaxParents - 1 {
		p := proc(uint32(i+2), uint64(i+2))
		l.Fork(p, prev)
		prev = p
	}
	if ps, known := l.Parents(prev); len(ps) != MaxParents-1 || !known {
		t.Fatalf("%d parents known %v, want %d and known", len(ps), known, MaxParents-1)
	}
}
