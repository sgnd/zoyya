package sensor

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ProcessKey names one process for its whole life: a PID is used again
// after its process ends, its start time is not.
type ProcessKey struct {
	PID   uint32
	Start uint64 // the start time, in ns since boot
}

// Kernel is what the kernel recorded at the hook about the process that
// connected. A program cannot change any of it.
type Kernel struct {
	Process ProcessKey
	ExeDev  uint32 // the device of the executable, in the kernel's encoding
	ExeIno  uint64 // its inode
}

// FileID is a file as stat names it: its device, in the encoding user space
// sees, and its inode.
type FileID struct {
	Dev, Ino uint64
}

// Exe is what /proc says about the executable of a process.
type Exe struct {
	Link       string // the text of /proc/<pid>/exe
	File       FileID // the file that link opens
	StartTicks uint64 // the start time, in clock ticks (/proc/<pid>/stat)
}

// Host is what Identify needs from the system.
type Host interface {
	// Exe reads the executable of pid from /proc: the link first, then the
	// file it opens, then the start time.
	Exe(pid uint32) (Exe, error)
	// InRoot names the file at path in the mount namespace of pid 1, without
	// following a symbolic link.
	InRoot(path string) (FileID, error)
}

// Why tells how far the path of a program was proven. Only WhyProven makes
// the path a fact; the zero value is the least.
type Why uint8

// The steps of the proof, from none to all.
const (
	// WhyGone: /proc gave nothing: the process ended, or the read was refused.
	WhyGone Why = iota
	// WhyExeDiffers: the process runs another file than the kernel recorded,
	// or its PID belongs to another process now.
	WhyExeDiffers
	// WhyNotOnHost: the path names another file, or none, on the host.
	WhyNotOnHost
	// WhyProven: the path names, on the host, the file the kernel ran.
	WhyProven
)

// Program is the program of one connection, as far as it was proven.
type Program struct {
	Path  string // the proven path; "" when it is not proven
	Shown string // the text of /proc/<pid>/exe, for display only
	Why   Why
}

// Identify proves the path of the program the kernel recorded, in three
// steps; the first that fails leaves the path empty, so the program is
// unknown and every rule that names a program treats it that way:
//
//  1. /proc/<pid>/exe opens the file the kernel recorded, and the process
//     has the start time the kernel recorded. Else the process ended, ran
//     exec, or its PID was reused.
//  2. The text of that link is an absolute path. The kernel prints it from
//     the reader's root, and for a file outside that root it prints a path
//     of another mount namespace: the text alone proves nothing.
//  3. That path, looked up in pid 1's mount namespace without following
//     links, is the same file. A bind mount, a container or FUSE that shows
//     a host path for another file fails here, and so does a deleted file
//     (" (deleted)" in the link).
func Identify(h Host, k Kernel) Program {
	exe, err := h.Exe(k.Process.PID)
	if err != nil {
		return Program{Why: WhyGone}
	}
	p := Program{Shown: exe.Link, Why: WhyExeDiffers}
	recorded := FileID{Dev: userDev(k.ExeDev), Ino: k.ExeIno}
	if k.ExeIno == 0 || exe.File != recorded || exe.StartTicks != startTicks(k.Process.Start) {
		return p
	}
	p.Why = WhyNotOnHost
	if !strings.HasPrefix(exe.Link, "/") {
		return p
	}
	if f, err := h.InRoot(exe.Link); err != nil || f != recorded {
		return p
	}
	p.Path, p.Why = exe.Link, WhyProven
	return p
}

// userDev turns a device number of the kernel's own encoding (major in the
// high 12 bits, minor in the low 20) into the one stat gives user space,
// as the kernel's new_encode_dev does.
func userDev(kernel uint32) uint64 {
	major, minor := uint64(kernel>>20), uint64(kernel&0xfffff)
	return minor&0xff | major<<8 | (minor&^0xff)<<12
}

// startTicks turns a start time in ns since boot into the clock ticks
// /proc/<pid>/stat prints. USER_HZ is 100 on every architecture zoyya
// supports. zoyyad reads /proc from the host's time namespace, so no offset
// applies.
func startTicks(ns uint64) uint64 { return ns / (1_000_000_000 / 100) }

// statStartField is the place of the start time among the fields after the
// name in /proc/<pid>/stat: field 22, where the state is field 3.
const statStartField = 22 - 3

// ParseStartTicks reads the start time from the text of /proc/<pid>/stat.
// The name in parentheses is the program's own and may hold any character,
// so the fields are counted after its last closing parenthesis.
func ParseStartTicks(stat []byte) (uint64, error) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("no name in the stat line")
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) <= statStartField {
		return 0, fmt.Errorf("%d fields after the name in the stat line", len(fields))
	}
	return strconv.ParseUint(fields[statStartField], 10, 64)
}

// Display is the text of the program for the log: the proven path, the path
// shown but not on the host after "not on the host: ", or the name the
// process gave itself, marked as unknown. Only a proven path starts with
// "/", so no other text can pass for one.
func (p Program) Display(comm string) string {
	switch {
	case p.Why == WhyProven:
		return p.Path
	case p.Why == WhyNotOnHost && p.Shown != "":
		return "not on the host: " + p.Shown
	}
	return "unknown (" + comm + ")"
}
