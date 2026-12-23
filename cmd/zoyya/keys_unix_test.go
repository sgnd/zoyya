//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/cli"
)

// rawPair opens a pty and takes its terminal side for the picker.
func rawPair(t *testing.T) (ptmx *os.File, keys cli.Keys, tty *os.File) {
	t.Helper()
	ptmx, tty = openPTYPair(t)
	keys, err := openKeys(tty)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	time.Sleep(settleTime + 50*time.Millisecond)
	if !keys.InPlace() {
		t.Fatal("a pty takes the settings for single keys")
	}
	return ptmx, keys, tty
}

func nextKey(t *testing.T, keys cli.Keys) cli.Key {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	k, err := keys.Next(ctx)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	return k
}

func write(t *testing.T, f *os.File, s string) {
	t.Helper()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// Keys from a real terminal: arrows in both forms, numbers, Enter, the
// letters, and the keys that leave. Ctrl-C and Ctrl-D come as keys, not as
// signals.
func TestRawKeysReadAPersonsKeys(t *testing.T) {
	ptmx, keys, _ := rawPair(t)
	write(t, ptmx, "\x1b[A\x1b[B\x1bOA\x1bOB3\rjk9q\x03\x04Q")
	want := []cli.Key{
		{Kind: cli.KeyUp}, {Kind: cli.KeyDown}, {Kind: cli.KeyUp}, {Kind: cli.KeyDown},
		{Kind: cli.KeyDigit, Digit: 3}, {Kind: cli.KeyEnter}, {Kind: cli.KeyDown}, {Kind: cli.KeyUp},
		{Kind: cli.KeyDigit, Digit: 9}, {Kind: cli.KeyLeave}, {Kind: cli.KeyLeave}, {Kind: cli.KeyLeave}, {Kind: cli.KeyLeave},
	}
	for i, w := range want {
		if got := nextKey(t, keys); got != w {
			t.Fatalf("key %d = %+v, want %+v", i, got, w)
		}
	}
}

// A lone Escape is the Escape key once the rest of a sequence does not come;
// a sequence the picker does not use is skipped whole, so none of its letters
// is read as a key.
func TestRawKeysTellEscapeFromASequence(t *testing.T) {
	ptmx, keys, _ := rawPair(t)
	write(t, ptmx, "\x1b")
	if got := nextKey(t, keys); got.Kind != cli.KeyLeave {
		t.Fatalf("a lone Escape = %+v, want leave", got)
	}
	write(t, ptmx, "\x1b[1;5A\x1b[H\x1bOP\x1b[3~2")
	for i := 0; i < 4; i++ {
		if got := nextKey(t, keys); got.Kind != cli.KeyOther {
			t.Fatalf("sequence %d = %+v, want a key the picker does not use", i, got)
		}
	}
	if got := nextKey(t, keys); got != (cli.Key{Kind: cli.KeyDigit, Digit: 2}) {
		t.Fatalf("after the sequences: %+v, want 2", got)
	}
}

// Keys waiting on the terminal when the picker opens are dropped: they were
// typed or pasted before the menu was there to read. The case it stops: a
// root shell gets a paste of two lines, "zoyya" and "ping -c 2 example.com";
// read as keys, the 2 and the newline would run the install unseen.
func TestRawKeysDropKeysTypedAhead(t *testing.T) {
	for _, ahead := range []string{"5", "ping -c 2 example.com\n", "2\r"} {
		ptmx, tty := openPTYPair(t)
		write(t, ptmx, ahead)
		time.Sleep(50 * time.Millisecond)
		keys, err := openKeys(tty)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(settleTime + 50*time.Millisecond)
		write(t, ptmx, "7")
		if got := nextKey(t, keys); got != (cli.Key{Kind: cli.KeyDigit, Digit: 7}) {
			t.Errorf("typed ahead %q: the first key is %+v, want the 7 typed after the menu", ahead, got)
		}
		_ = keys.Close()
	}
}

// Bytes that come in the first moments after the picker opens are dropped
// too: a paste that arrives in pieces (over a slow link) has its rest
// arrive after the drop. No person reads the menu and chooses that fast. As
// the picker does, the test waits for a key at once, while the paste comes.
func TestRawKeysDropAPasteThatArrivesJustAfterTheStart(t *testing.T) {
	ptmx, tty := openPTYPair(t)
	keys, err := openKeys(tty)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	got := make(chan cli.Key, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		k, _ := keys.Next(ctx)
		got <- k
	}()
	write(t, ptmx, "ping -c 2 example.com\n")
	time.Sleep(settleTime + 50*time.Millisecond)
	write(t, ptmx, "q")
	if k := <-got; k.Kind != cli.KeyLeave {
		t.Errorf("the first key is %+v, want the q typed after the menu", k)
	}
}

// A SIGHUP while the picker holds a terminal that stays open ends the wait
// with an error, so the picker gives the terminal back; after Close a SIGHUP
// has its usual effect again.
func TestRawKeysEndOnAHangup(t *testing.T) {
	_, tty := openPTYPair(t)
	fd := int(tty.Fd())
	before, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := openKeys(tty)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = unix.Kill(os.Getpid(), unix.SIGHUP) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := keys.Next(ctx); !errors.Is(err, errHangup) {
		t.Fatalf("err %v, want the hangup", err)
	}
	if err := keys.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if *after != *before {
		t.Errorf("the settings after a hangup differ from before: %+v, were %+v", after, before)
	}
}

// Close gives the terminal back with the settings it had: line editing,
// echo and the signal keys on again. A second Close changes nothing.
func TestRawKeysGiveTheTerminalBack(t *testing.T) {
	_, tty := openPTYPair(t)
	fd := int(tty.Fd())
	before, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := openKeys(tty)
	if err != nil {
		t.Fatal(err)
	}
	during, _ := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if during.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) != 0 {
		t.Errorf("while the picker reads, line editing, echo or the signal keys are on: %#x", during.Lflag)
	}
	if during.Oflag != before.Oflag {
		t.Errorf("output settings changed: %#x, were %#x", during.Oflag, before.Oflag)
	}
	for range 2 {
		if err := keys.Close(); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if *after != *before {
		t.Errorf("the settings after Close differ from before: %+v, were %+v", after, before)
	}
}

// A signal ends the wait for a key.
func TestRawKeysEndWithTheContext(t *testing.T) {
	_, keys, _ := rawPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err := keys.Next(ctx)
	if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Errorf("err %v after %v, want the context's end within a second", err, time.Since(start))
	}
}

// A terminal that closes ends the wait with an error, at once and without a
// busy loop.
func TestRawKeysEndWhenTheTerminalCloses(t *testing.T) {
	ptmx, keys, _ := rawPair(t)
	time.AfterFunc(50*time.Millisecond, func() { ptmx.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := keys.Next(ctx)
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the terminal's end", err)
	}
	if _, err := keys.Next(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a second read: err %v, want the terminal's end again", err)
	}
}

// The width of a pty is the width it was given.
func TestTerminalWidthReadsThePty(t *testing.T) {
	ptmx, tty := openPTYPair(t)
	if err := unix.IoctlSetWinsize(int(ptmx.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 40}); err != nil {
		t.Fatal(err)
	}
	if got := terminalWidth(tty); got != 40 {
		t.Errorf("width %d, want 40", got)
	}
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := terminalWidth(f); got != 0 {
		t.Errorf("a file has width %d, want 0", got)
	}
}

// A file is no terminal: the picker does not take it.
func TestOpenKeysRefusesAFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if k, err := openKeys(f); err == nil {
		t.Errorf("a file was taken as a terminal: %v", k)
	}
}
