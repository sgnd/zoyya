package linux

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The exec map of bpf/sensor.c: for each process, the file it ran at its
// last exec. The process programs keep it; the connect programs read it.
// The daemon writes an entry for each process that ran before the programs
// were loaded, and removes the entries of processes that ended without the
// exit program seeing it.
const (
	execMapName      = "exec_map"
	execAccountsName = "exec_uids"
	execMissesName   = "exec_misses"
	execShareUIDName = "exec_share_uid"
	// execMapSize is how many processes the exec map holds; execShare is
	// how many of them one account may hold.
	execMapSize = 131_072
	execShare   = execMapSize / 4
	// execCharged marks an entry that counts in exec_uids.
	execCharged = 1
)

// The slots of exec_misses.
const (
	missFull  = 0 // the exec map was full
	missShare = 1 // the account held its share
)

// execKey mirrors struct proc_key: a process, with its start in clock
// ticks since boot.
type execKey struct {
	Start uint64
	Tgid  uint32
	Pad   uint32
}

// execEntry mirrors struct exec_entry.
type execEntry struct {
	ExeIno uint64
	Time   uint64
	ExeDev uint32
	UID    uint32
	Flags  uint32
	Pad    uint32
}

// execTable is the exec map, as the seed and the sweep use it.
type execTable interface {
	// Add writes v for k, unless k has an entry: the kernel's is newer.
	Add(k execKey, v execEntry) error
	// Keys lists the keys. When the map changes under the listing it may
	// end early: it then returns the keys so far and an error.
	Keys() ([]execKey, error)
	// Delete removes the entry of k; one already gone is no error.
	Delete(k execKey) error
	// RecountAccounts sets the count of each account in exec_uids to the
	// charged entries it holds in the exec map, and removes the accounts
	// that hold none. It puts right counts a removal outside the exit
	// program left behind, which the pinned map would otherwise keep
	// across restarts, and keeps room for the accounts in use.
	RecountAccounts() error
}

// The file systems where stat may give an executable another device or
// inode than the kernel records: btrfs gives the subvolume's device, which
// the programs record only where the kernel describes btrfs's types, and
// an overlayfs whose layers are on different file systems gives the
// layer's device and inode.
const (
	btrfsMagic     = 0x9123683e
	overlayfsMagic = 0x794c7630
)

// procs is /proc, as the seed and the sweep read it.
type procs interface {
	sensor.Host
	// PIDs lists the processes running now.
	PIDs() ([]uint32, error)
	// Stat reads /proc/<pid>/stat. A process that is gone matches
	// fs.ErrNotExist.
	Stat(pid uint32) (sensor.Stat, error)
}

// seed writes an exec entry and a lineage entry for each process that runs
// now. The process programs must be attached first, so a process that
// starts during the seed is theirs. An entry proves only what the process
// ran when it was read: a process that pointed its executable at another
// file before the programs were loaded passes for that file.
//
// Each process is read twice, its start before and after its executable, so
// a process that ended or ran exec in between is left out. A process whose
// executable is on overlayfs, or on btrfs when the programs cannot record
// btrfs's subvolume device (btrfsTypes false), gets no exec entry: the
// entry would hold the device and inode stat gives, the connect program
// would compare them with the kernel's, and there they may differ, which
// would read as an executable changed. Such a process shows as "no exec
// record" instead. A child that a process forks after the seed listed the
// processes, and before the seed reached its parent, gets no entry either:
// the fork program found none to copy. It shows as "no exec record" until
// it runs exec.
//
// It returns how many processes got no exec entry because the map refused
// it.
func seed(p procs, t execTable, l *sensor.Lineage, btrfsTypes bool) (missed uint64, err error) {
	pids, err := p.PIDs()
	if err != nil {
		return 0, fmt.Errorf("listing the processes: %w", err)
	}
	for _, pid := range pids {
		st, err := p.Stat(pid)
		if err != nil {
			continue
		}
		exe, err := p.Exe(pid)
		if err != nil || exe.StartTicks != st.StartTicks {
			continue // a kernel thread, or the process ended or changed
		}
		k := sensor.Kernel{Process: sensor.ProcessKey{PID: pid, Start: st.StartTicks * sensor.TickNS},
			ExeDev: sensor.KernelDev(exe.File.Dev), ExeIno: exe.File.Ino}
		if exe.FSMagic != overlayfsMagic && (exe.FSMagic != btrfsMagic || btrfsTypes) {
			if err := t.Add(execKey{Start: st.StartTicks, Tgid: pid}, execEntry{ExeIno: k.ExeIno, ExeDev: k.ExeDev}); err != nil {
				missed++
			}
		}
		l.Seed(k.Process, sensor.Identify(p, k), st.Comm, st.PPID == 0)
	}
	return missed, nil
}

// sweep removes the exec entries of processes that are gone: no process has
// the entry's PID, or the one that has it started at another time. The
// exit program removes almost every entry; what is left are processes the
// seed read and that ended before the programs ran, and exits whose read
// of the process failed. Then it recounts exec_uids from the entries that
// are left, so a charged entry removed here gives its count back. It runs
// at each start and every hour.
func sweep(p procs, t execTable) (removed int, err error) {
	keys, err := t.Keys()
	for _, k := range keys {
		st, serr := p.Stat(k.Tgid)
		if serr == nil && st.StartTicks == k.Start || serr != nil && !errors.Is(serr, fs.ErrNotExist) {
			continue
		}
		if derr := t.Delete(k); derr != nil {
			err = errors.Join(err, derr)
			continue
		}
		removed++
	}
	return removed, errors.Join(err, t.RecountAccounts())
}

// execCheck is the doctor line of the exec records: how many processes
// started without one since zoyyad started, because the map was full and
// because their account held its share (uid is the last such account).
// Their connections show as unknown.
func execCheck(full, share uint64, uid uint32, err error) sensor.Check {
	const name = "exec records"
	switch {
	case err != nil:
		return sensor.Check{Name: name, Message: "the count of processes without an exec record cannot be read: " + err.Error(),
			Fix: "restart zoyyad; if the count still cannot be read, report it"}
	case full == 0 && share == 0:
		return sensor.Check{Name: name, Status: sensor.OK, Message: "every process zoyya saw start has an exec record"}
	}
	var msg, fix string
	if full > 0 {
		msg = fmt.Sprintf("%d process(es) started without an exec record: the exec map of %d processes, or its table of accounts, was full", full, execMapSize)
		fix = "find what runs so many processes; once they end, new processes get exec records again"
	}
	if share > 0 {
		if msg != "" {
			msg += "; "
			fix += "; "
		}
		msg += fmt.Sprintf("%d process(es) started without an exec record: their account held its share of %d processes (last: account %d)",
			share, execShare, uid)
		fix += fmt.Sprintf("find what account %d runs; once its processes end, it gets exec records again", uid)
	}
	return sensor.Check{Name: name, Message: msg + "; their connections show as unknown", Fix: fix}
}

// charges counts the charged entries of each account among entries.
func charges(entries []execEntry) map[uint32]uint64 {
	n := map[uint32]uint64{}
	for _, e := range entries {
		if e.Flags&execCharged != 0 {
			n[e.UID]++
		}
	}
	return n
}
