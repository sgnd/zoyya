package presence

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Proc is what the check reads of the caller's process.
type Proc struct {
	// Start is when the process started, in clock ticks since boot: with
	// the id it names one process, as polkit names it.
	Start uint64
	// TTY is the device number of its controlling terminal; 0: none.
	TTY uint64
}

// Procs reads a process by id. An error means the process is not there or
// cannot be read.
type Procs interface {
	Proc(pid int32) (Proc, error)
}

// ProcFS reads processes from a /proc folder.
type ProcFS struct{ Root string }

// Proc reads /proc/PID/stat.
func (f ProcFS) Proc(pid int32) (Proc, error) {
	if pid < 1 {
		return Proc{}, fmt.Errorf("process id %d", pid)
	}
	b, err := os.ReadFile(filepath.Join(f.Root, strconv.Itoa(int(pid)), "stat"))
	if err != nil {
		return Proc{}, err
	}
	return parseStat(string(b))
}

// parseStat reads the controlling terminal (field 7) and the start time
// (field 22) from /proc/PID/stat. The name, field 2, sits in brackets and
// may hold spaces and brackets, so the fields are counted from the last
// closing bracket.
func parseStat(s string) (Proc, error) {
	end := strings.LastIndexByte(s, ')')
	if end < 0 {
		return Proc{}, errors.New("no name in the stat line")
	}
	rest := strings.Fields(s[end+1:])
	// rest[0] is field 3.
	if len(rest) < 20 {
		return Proc{}, errors.New("the stat line is short")
	}
	tty, err := strconv.ParseInt(rest[4], 10, 64)
	if err != nil {
		return Proc{}, fmt.Errorf("the terminal field: %w", err)
	}
	start, err := strconv.ParseUint(rest[19], 10, 64)
	if err != nil {
		return Proc{}, fmt.Errorf("the start field: %w", err)
	}
	// The kernel prints tty_nr as a signed int; a negative one names no
	// terminal zoyyad can read.
	if tty < 0 {
		tty = 0
	}
	return Proc{Start: start, TTY: uint64(tty)}, nil
}

// clockTick is the length of a clock tick of /proc (USER_HZ), which Linux
// fixes at 100 per second on every architecture.
const clockTick = 10 * time.Millisecond

// startedBy says the process started no later than a moment that lies
// sinceThen before now, where now is the time since boot. A tick of slack
// covers the rounding of the start time down to whole ticks.
func startedBy(p Proc, now, sinceThen time.Duration) bool {
	then := now - sinceThen
	return time.Duration(p.Start)*clockTick <= then+clockTick
}

// ttyPath is the device file of the terminal with device number nr, as
// /proc encodes it: a pseudo-terminal (/dev/pts/N, major 136, minor N) or a
// virtual console (/dev/ttyN, major 4, minors 1 to 63). Any other terminal
// (a serial line, the console) is not read.
func ttyPath(nr uint64) (string, bool) {
	major := (nr >> 8) & 0xfff
	minor := (nr & 0xff) | ((nr >> 12) & 0xfff00)
	switch {
	case major == 136:
		return "/dev/pts/" + strconv.FormatUint(minor, 10), true
	case major == 4 && minor >= 1 && minor <= 63:
		return "/dev/tty" + strconv.FormatUint(minor, 10), true
	}
	return "", false
}
