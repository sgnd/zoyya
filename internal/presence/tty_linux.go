package presence

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// NewLinux is the person check of this Linux machine: polkit through
// busctl run by r, the processes of /proc, the boot clock and the
// terminals under /dev.
func NewLinux(r Runner) *Linux {
	return &Linux{Bus: Busctl{Run: r}, Procs: ProcFS{Root: "/proc"}, Boot: bootClock, OpenTTY: openTTY,
		HasAction: func() bool { return hasAction("") }}
}

// actionDirs are the folders polkit reads actions from: the first since
// always, the other two since polkit 126.
var actionDirs = []string{"/usr/share/polkit-1/actions", "/usr/local/share/polkit-1/actions", "/etc/polkit-1/actions"}

// hasAction says the file of ActionID is a regular file in one of the
// folders polkit reads, below root.
func hasAction(root string) bool {
	for _, d := range actionDirs {
		if fi, err := os.Lstat(root + d + "/" + PolicyFile); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// bootClock is the time since boot, CLOCK_BOOTTIME, on which /proc counts
// the start of a process.
func bootClock() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

// devTTY is a terminal opened for reading only. zoyyad holds no capability
// to write to a terminal of another account, and needs none: the prompt
// goes through the caller's connection.
type devTTY struct{ f *os.File }

// openTTY opens the terminal at path for reading, without following a
// link, without making it zoyyad's controlling terminal, and checks through
// the descriptor that it is the character device nr.
func openTTY(path string, nr uint64) (TTY, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOCTTY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != nr {
		f.Close()
		return nil, fmt.Errorf("%s is not the caller's terminal", path)
	}
	return devTTY{f: f}, nil
}

func (t devTTY) Flush() error {
	sc, err := t.f.SyscallConn()
	if err != nil {
		return err
	}
	var ierr error
	if err := sc.Control(func(fd uintptr) { ierr = unix.IoctlSetInt(int(fd), unix.TCFLSH, unix.TCIFLUSH) }); err != nil {
		return err
	}
	return ierr
}

func (t devTTY) ReadLine(deadline time.Time) (string, error) {
	if err := t.f.SetReadDeadline(deadline); err != nil {
		return "", err
	}
	var line []byte
	buf := make([]byte, MaxAnswer)
	for len(line) < MaxAnswer {
		n, err := t.f.Read(buf[:MaxAnswer-len(line)])
		line = append(line, buf[:n]...)
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			return string(line[:i]), nil
		}
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return "", ErrDeadline
		case err != nil:
			return "", err
		case n == 0:
			return "", errors.New("the terminal closed")
		}
	}
	return string(line), nil
}

func (t devTTY) Close() error { return t.f.Close() }
