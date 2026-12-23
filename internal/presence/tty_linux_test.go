package presence

import (
	"errors"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a new pty pair: the side a person's keys come from, and the
// path and device number of the terminal side.
func openPTY(t *testing.T) (ptmx *os.File, path string, nr uint64) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	t.Cleanup(func() { ptmx.Close() })
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		t.Fatalf("unlocking the pty: %v", errno)
	}
	var n uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); errno != 0 {
		t.Fatalf("reading the pty number: %v", errno)
	}
	path = "/dev/pts/" + strconv.FormatUint(uint64(n), 10)
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	if got, ok := ttyPath(st.Rdev); !ok || got != path {
		t.Fatalf("ttyPath(%#x) = %q; the terminal is %s", st.Rdev, got, path)
	}
	return ptmx, path, st.Rdev
}

// What was typed before the prompt is dropped; the line typed after is
// read; a line that does not come ends at the deadline.
func TestTheTerminalDropsTypeAheadAndReadsTheNextLine(t *testing.T) {
	ptmx, path, nr := openPTY(t)
	tty, err := openTTY(path, nr)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	if _, err := ptmx.WriteString("typed-ahead\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the line discipline takes it
	if err := tty.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := ptmx.WriteString("abc234\n"); err != nil {
		t.Fatal(err)
	}
	line, err := tty.ReadLine(time.Now().Add(5 * time.Second))
	if err != nil || line != "abc234" {
		t.Fatalf("line %q, err %v", line, err)
	}
	start := time.Now()
	if _, err := tty.ReadLine(time.Now().Add(100 * time.Millisecond)); !errors.Is(err, ErrDeadline) {
		t.Fatalf("err %v; want the deadline", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the read did not end at its deadline")
	}
}

func TestTheTerminalReadsAtMostMaxAnswer(t *testing.T) {
	ptmx, path, nr := openPTY(t)
	tty, err := openTTY(path, nr)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	long := make([]byte, 3*MaxAnswer)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := ptmx.Write(append(long, '\n')); err != nil {
		t.Fatal(err)
	}
	line, err := tty.ReadLine(time.Now().Add(5 * time.Second))
	if err != nil || len(line) != MaxAnswer {
		t.Fatalf("%d bytes, err %v; want %d", len(line), err, MaxAnswer)
	}
}

// Only the caller's own terminal opens: another device at that path, a
// link, or a file that is not a character device is refused.
func TestOpenTTYRefusesAnythingButTheCallersTerminal(t *testing.T) {
	_, path, nr := openPTY(t)
	if _, err := openTTY(path, nr+1); err == nil {
		t.Fatal("a terminal of another number opened")
	}
	var st unix.Stat_t
	if err := unix.Stat("/dev/null", &st); err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY("/dev/null", nr); err == nil {
		t.Fatal("/dev/null opened as the caller's terminal")
	}
	link := t.TempDir() + "/tty"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY(link, nr); err == nil {
		t.Fatal("a link to the terminal was followed")
	}
	file := t.TempDir() + "/file"
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY(file, 0); err == nil {
		t.Fatal("a plain file opened as a terminal")
	}
}

func TestProcFSReadsThisProcess(t *testing.T) {
	p, err := ProcFS{Root: "/proc"}.Proc(int32(os.Getpid()))
	if err != nil || p.Start == 0 {
		t.Fatalf("proc %+v, err %v", p, err)
	}
	now, err := bootClock()
	if err != nil {
		t.Fatal(err)
	}
	if !startedBy(p, now, 0) {
		t.Fatalf("this process (start %d ticks) did not start by now (%v since boot)", p.Start, now)
	}
	if _, err := (ProcFS{Root: "/proc"}).Proc(0); err == nil {
		t.Fatal("process 0 read")
	}
}

func TestHasActionLooksInPolkitsFolders(t *testing.T) {
	root := t.TempDir()
	if hasAction(root) {
		t.Fatal("found an action in an empty root")
	}
	dir := root + "/usr/local/share/polkit-1/actions"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", dir+"/"+PolicyFile); err != nil {
		t.Fatal(err)
	}
	if hasAction(root) {
		t.Fatal("a link counts as the action file")
	}
	if err := os.Remove(dir + "/" + PolicyFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/"+PolicyFile, []byte(Policy()), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasAction(root) {
		t.Fatal("the action file in the local folder was not found")
	}
}
