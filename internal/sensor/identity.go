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
	// NoExecRecord: the kernel holds no record of the file the process ran
	// at its exec (the exec map was full, or the process is older than the
	// programs and the daemon could not read it).
	NoExecRecord bool
	// ExeChanged: the executable is not the file the process ran at its
	// exec. prctl(PR_SET_MM, PR_SET_MM_MAP) with exe_fd points it at any
	// file the caller may run, without an exec.
	ExeChanged bool
}

// FileID is a file as stat names it: its device, in the encoding user space
// sees, and its inode.
type FileID struct {
	Dev, Ino uint64
}

// Stamp is what changes when a file's content may have changed: its size
// and its modification and change times, in ns.
type Stamp struct {
	Size         int64
	Mtime, Ctime int64
}

// Exe is what /proc says about the executable of a process.
type Exe struct {
	Link       string // the text of /proc/<pid>/exe
	File       FileID // the file that link opens
	Stamp      Stamp  // and its stamp, from the same stat
	StartTicks uint64 // the start time, in clock ticks (/proc/<pid>/stat)
	FSMagic    int64  // the type of the file's file system, as statfs gives it
	// Birth is when the file was made, in ns, as statx gives it; HasBirth
	// is false where the file system keeps no birth time.
	Birth    int64
	HasBirth bool
}

// HostFile is a file as a look-up in pid 1's mount namespace finds it.
type HostFile struct {
	File FileID
	Size int64
	// Birth is when the file was made, in ns; HasBirth is false where the
	// file system keeps no birth time.
	Birth    int64
	HasBirth bool
}

// Host is what Identify needs from the system.
type Host interface {
	// Exe reads the executable of pid from /proc: the link first, then the
	// file it opens, then the start time.
	Exe(pid uint32) (Exe, error)
	// InRoot names the file at path in the mount namespace of pid 1, without
	// following a symbolic link.
	InRoot(path string) (FileID, error)
	// LookUp is InRoot with the file's size and birth time, read from the
	// same open file.
	LookUp(path string) (HostFile, error)
	// Hash is the SHA-256 of exe, the executable of pid, in hex, or "" when
	// it is not known yet or will not be: it never waits for the hash.
	Hash(pid uint32, exe Exe) string
	// Proofs is where the paths of proven files are kept for upgrades; nil
	// keeps none.
	Proofs() *Proofs
}

// Why tells how far the path of a program was proven. Only WhyProven makes
// the path a fact; the zero value is the least.
type Why uint8

// The steps of the proof, from none to all.
const (
	// WhyGone: /proc gave nothing: the process ended, or the read was refused.
	WhyGone Why = iota
	// WhyNoExecRecord: the kernel holds no record of the process's exec.
	WhyNoExecRecord
	// WhyExeChanged: the process points its executable at another file than
	// the one it ran at its exec.
	WhyExeChanged
	// WhyExecSince: the process ran exec after it connected the socket, so
	// the program that sends on it now may be another.
	WhyExecSince
	// WhyRecordLost: a record of the process's exec may have been lost, so
	// the program the sensor holds for it may not be the one it runs.
	WhyRecordLost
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
	// Hash is the SHA-256 of the proven file, in hex; "" when the path is
	// not proven, or the hash is not known yet or will not be (Host.Hash).
	Hash string
}

// Identify proves the path of the program the kernel recorded, in four
// steps; the first that fails leaves the path empty, so the program is
// unknown and every rule that names a program treats it that way:
//
//  0. The kernel holds the record of the process's exec, and the
//     executable it recorded at the hook is the file of that exec.
//  1. /proc/<pid>/exe opens the file the kernel recorded, and the process
//     has the start time the kernel recorded. Else the process ended, ran
//     exec, or its PID was reused.
//  2. The text of that link is an absolute path. The kernel prints it from
//     the reader's root, and for a file outside that root it prints a path
//     of another mount namespace: the text alone proves nothing.
//  3. That path, looked up in pid 1's mount namespace without following
//     links, is the same file. A bind mount, a container or FUSE that shows
//     a host path for another file fails here, and so does a deleted file
//     (" (deleted)" in the link), with one exception: a file replaced while
//     it ran, as a package upgrade replaces it, keeps the path it was
//     proven at before (Proofs).
//
// When step 1 fails because /proc no longer shows that process, the path
// may still be proven from the kernel's record alone, through the files
// proven before (Proofs.exited). Such a program carries no hash.
//
// A proven program carries the hash of its file when the host has it.
func Identify(h Host, k Kernel) Program {
	switch {
	case k.NoExecRecord:
		return Program{Why: WhyNoExecRecord}
	case k.ExeChanged:
		return Program{Why: WhyExeChanged}
	}
	recorded := FileID{Dev: userDev(k.ExeDev), Ino: k.ExeIno}
	exe, err := h.Exe(k.Process.PID)
	if err != nil {
		return exited(h, k, recorded, Program{Why: WhyGone})
	}
	p := Program{Shown: exe.Link, Why: WhyExeDiffers}
	if k.ExeIno == 0 {
		return p
	}
	if exe.File != recorded || exe.StartTicks != startTicks(k.Process.Start) {
		return exited(h, k, recorded, p)
	}
	p.Why = WhyNotOnHost
	if !strings.HasPrefix(exe.Link, "/") {
		return p
	}
	proofs := h.Proofs()
	path := exe.Link
	if f, err := h.InRoot(path); err == nil && f == recorded {
		proofs.add(exe, path)
	} else if path = proofs.replaced(exe); path == "" {
		return p
	}
	p.Path, p.Why, p.Hash = path, WhyProven, h.Hash(k.Process.PID, exe)
	return p
}

// exited proves the program of a process /proc no longer shows as the
// kernel recorded it, from that record and the files proven before, or
// returns failed.
func exited(h Host, k Kernel, recorded FileID, failed Program) Program {
	if k.ExeIno == 0 {
		return failed
	}
	if path := h.Proofs().exited(recorded, k.Process.Start, h.LookUp); path != "" {
		return Program{Path: path, Shown: path, Why: WhyProven}
	}
	return failed
}

// userDev turns a device number of the kernel's own encoding (major in the
// high 12 bits, minor in the low 20) into the one stat gives user space,
// as the kernel's new_encode_dev does.
func userDev(kernel uint32) uint64 {
	major, minor := uint64(kernel>>20), uint64(kernel&0xfffff)
	return minor&0xff | major<<8 | (minor&^0xff)<<12
}

// KernelDev turns a device number as stat gives it to user space into the
// kernel's own encoding, the one the programs record: the inverse of
// userDev for every device the kernel's encoding holds (a major below 4096,
// a minor below 2^20).
func KernelDev(user uint64) uint32 {
	major := (user >> 8) & 0xfff
	minor := user&0xff | (user>>12)&0xfff00
	return uint32(major<<20 | minor)
}

// TickNS is one clock tick of /proc/<pid>/stat in ns: USER_HZ is 100 on
// every architecture zoyya supports.
const TickNS = 1_000_000_000 / 100

// startTicks turns a start time in ns since boot into the clock ticks
// /proc/<pid>/stat prints. zoyyad reads /proc from the host's time
// namespace, so no offset applies.
func startTicks(ns uint64) uint64 { return ns / TickNS }

// Stat is what zoyya reads from /proc/<pid>/stat.
type Stat struct {
	Comm       string // the name the process gave itself
	PPID       uint32 // its parent now; 0 for the first process and kthreadd
	StartTicks uint64 // its start, in clock ticks since boot
}

// The places of the fields read, among the fields after the name in
// /proc/<pid>/stat, where the state (field 3) is the first.
const (
	statPPIDField  = 4 - 3
	statStartField = 22 - 3
)

// ParseStat reads the text of /proc/<pid>/stat. The name in parentheses is
// the program's own and may hold any character, so the fields are counted
// after its last closing parenthesis.
func ParseStat(stat []byte) (Stat, error) {
	open := bytes.IndexByte(stat, '(')
	end := bytes.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return Stat{}, errors.New("no name in the stat line")
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) <= statStartField {
		return Stat{}, fmt.Errorf("%d fields after the name in the stat line", len(fields))
	}
	ppid, err := strconv.ParseUint(fields[statPPIDField], 10, 32)
	if err != nil {
		return Stat{}, fmt.Errorf("the parent in the stat line: %w", err)
	}
	start, err := strconv.ParseUint(fields[statStartField], 10, 64)
	if err != nil {
		return Stat{}, fmt.Errorf("the start in the stat line: %w", err)
	}
	return Stat{Comm: string(stat[open+1 : end]), PPID: uint32(ppid), StartTicks: start}, nil
}

// notOnHost starts the text of a program whose path names another file, or
// none, on the host.
const notOnHost = "not on the host: "

// unknownWhy is the cause in the text of an unknown program, for each step
// of the proof that has one. WhyGone, the zero value, has none: it also
// stands for a program nothing was learnt about.
var unknownWhy = []struct {
	why    Why
	reason string // the word an answer gives for it
	text   string // what the log says after "unknown, "
}{
	{WhyNoExecRecord, "no_exec_record", "no exec record"},
	{WhyExeChanged, "executable_changed", "executable changed"},
	{WhyExecSince, "exec_since_connect", "ran exec since it connected"},
	{WhyRecordLost, "exec_record_lost", "exec record lost"},
	{WhyExeDiffers, "process_changed", "file or process changed"},
}

// Display is the text of the program for the log: the proven path, the path
// shown but not on the host after "not on the host: ", or the name the
// process gave itself, marked as unknown, with the cause when there is one.
// Only a proven path starts with "/", so no other text can pass for one.
// ParseDisplay reads the text back.
func (p Program) Display(comm string) string {
	switch {
	case p.Why == WhyProven:
		return p.Path
	case p.Why == WhyNotOnHost && p.Shown != "":
		return notOnHost + p.Shown
	}
	for _, u := range unknownWhy {
		if u.why == p.Why {
			return "unknown, " + u.text + " (" + comm + ")"
		}
	}
	return "unknown (" + comm + ")"
}

// The proof of a program, as ParseDisplay reads it from the log.
const (
	ProofProven    = "proven"      // the path names, on the host, the file the kernel ran
	ProofNotOnHost = "not_on_host" // the path the process showed names another file, or none, on the host
	ProofUnknown   = "unknown"     // the path was not proven; Reason says why when the log says it
)

// ReasonNotKnown is the reason of an unknown program whose text names no
// cause: the process had ended, or the row was written before causes were.
const ReasonNotKnown = "not_known"

// Proof is what the text of a program in the log says of its proof.
type Proof struct {
	Proof  string // ProofProven, ProofNotOnHost or ProofUnknown
	Reason string // for ProofUnknown: a reason word of Display, or ReasonNotKnown
	// Name is the proven path, the path shown, or the name the process gave
	// itself; "" when the text holds none.
	Name string
}

// ParseDisplay reads the text Display wrote. A text it does not know is an
// unknown program with no known reason, never a proven one: only a text
// that starts with "/" is a proven path.
func ParseDisplay(text string) Proof {
	if strings.HasPrefix(text, "/") {
		return Proof{Proof: ProofProven, Name: text}
	}
	if shown, ok := strings.CutPrefix(text, notOnHost); ok {
		return Proof{Proof: ProofNotOnHost, Name: shown}
	}
	rest, ok := strings.CutPrefix(text, "unknown")
	if !ok {
		return Proof{Proof: ProofUnknown, Reason: ReasonNotKnown}
	}
	if comm, ok := strings.CutPrefix(rest, " ("); ok && strings.HasSuffix(comm, ")") {
		return Proof{Proof: ProofUnknown, Reason: ReasonNotKnown, Name: strings.TrimSuffix(comm, ")")}
	}
	for _, u := range unknownWhy {
		if comm, ok := strings.CutPrefix(rest, ", "+u.text+" ("); ok && strings.HasSuffix(comm, ")") {
			return Proof{Proof: ProofUnknown, Reason: u.reason, Name: strings.TrimSuffix(comm, ")")}
		}
	}
	return Proof{Proof: ProofUnknown, Reason: ReasonNotKnown}
}

// Reasons are the reason words of an unknown program, ReasonNotKnown last.
func Reasons() []string {
	out := make([]string, 0, len(unknownWhy)+1)
	for _, u := range unknownWhy {
		out = append(out, u.reason)
	}
	return append(out, ReasonNotKnown)
}
