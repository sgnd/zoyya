//go:build linux || darwin || freebsd || netbsd || openbsd

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/cli"
)

// How long a read waits before it looks at the context again, how long a
// lone Escape waits for the rest of an arrow key's sequence, and how long
// after the start bytes are dropped: the rest of a paste that arrives in
// pieces. No person reads the menu and chooses that fast.
const (
	keyPoll    = 100 * time.Millisecond
	escapeGap  = 50 * time.Millisecond
	settleTime = 150 * time.Millisecond
)

// rawKeys reads keys from a terminal set to give each key at once, without
// echo, and without the signals of Ctrl-C and Ctrl-Z: Ctrl-C arrives as a
// key, so the picker leaves through its own path and gives the terminal back
// as it was. A SIGHUP while it holds the terminal ends the wait the same
// way. Output processing stays as it was, so a newline still starts a new
// line.
type rawKeys struct {
	fd     int
	old    unix.Termios
	buf    []byte
	closed bool
	// settled is when bytes stop being dropped.
	settled time.Time
	hangup  chan os.Signal
}

// openKeys takes the terminal on f for the picker. A terminal that refuses
// the settings is read a line at a time instead.
func openKeys(f *os.File) (cli.Keys, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, fmt.Errorf("reading the terminal settings: %w", err)
	}
	raw := *old
	raw.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG | unix.IEXTEN
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &raw); err != nil {
		return newLineKeys(f), nil
	}
	// The input waiting on the terminal is dropped: it was typed or pasted
	// before the menu was there, and a pasted line such as "ping -c 2 host"
	// would otherwise pick a line and run it unseen. Done apart from the
	// settings, as setting them with a flush first waits for the output to
	// drain, which a terminal stopped with Ctrl-S never does.
	if err := flushInput(fd); err != nil {
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, old)
		return nil, fmt.Errorf("dropping the keys typed ahead: %w", err)
	}
	k := &rawKeys{fd: fd, old: *old, settled: time.Now().Add(settleTime), hangup: make(chan os.Signal, 1)}
	signal.Notify(k.hangup, syscall.SIGHUP)
	return k, nil
}

func (k *rawKeys) InPlace() bool { return true }

// Close sets the terminal back to the settings it had, and gives SIGHUP its
// usual effect again.
func (k *rawKeys) Close() error {
	if k.closed {
		return nil
	}
	k.closed = true
	err := unix.IoctlSetTermios(k.fd, ioctlWriteTermios, &k.old)
	signal.Stop(k.hangup)
	return err
}

func (k *rawKeys) Next(ctx context.Context) (cli.Key, error) {
	for {
		if key, n, ok := parseKey(k.buf, false); ok {
			k.buf = k.buf[n:]
			return key, nil
		}
		wait := time.Duration(0) // until a byte comes
		if len(k.buf) > 0 {
			wait = escapeGap // the rest of a sequence comes with it, or never
		}
		got, err := k.fill(ctx, wait)
		if err != nil {
			return cli.Key{}, err
		}
		if !got {
			key, n, _ := parseKey(k.buf, true)
			k.buf = k.buf[n:]
			return key, nil
		}
	}
}

// errClosed is a terminal that closed: its read gives no more bytes.
// errHangup is a SIGHUP while the picker holds the terminal.
var (
	errClosed = errors.New("the terminal closed")
	errHangup = errors.New("the terminal hung up")
)

// fill reads the bytes the terminal has. It waits until some come, ctx ends
// or the terminal closes; with wait above zero, at most that long, and then
// it reports no bytes.
func (k *rawKeys) fill(ctx context.Context, wait time.Duration) (bool, error) {
	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		select {
		case <-k.hangup:
			return false, errHangup
		default:
		}
		step := keyPoll
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return false, nil
			}
			step = min(step, left)
		}
		var set unix.FdSet
		set.Set(k.fd)
		tv := unix.NsecToTimeval(step.Nanoseconds())
		n, err := unix.Select(k.fd+1, &set, nil, nil, &tv)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return false, fmt.Errorf("waiting for a key: %w", err)
		case n == 0:
			continue
		}
		var b [64]byte
		r, err := unix.Read(k.fd, b[:])
		switch {
		case errors.Is(err, unix.EINTR), errors.Is(err, unix.EAGAIN):
			continue
		case errors.Is(err, unix.EIO), r == 0 && err == nil:
			return false, errClosed
		case err != nil:
			return false, fmt.Errorf("reading a key: %w", err)
		}
		if time.Now().Before(k.settled) {
			continue // the rest of a paste, not a key
		}
		k.buf = append(k.buf, b[:r]...)
		return true, nil
	}
}

// parseKey reads the first key of buf and how many bytes it takes. ok is
// false when buf holds only the start of a key; with final, nothing more is
// coming, so a lone Escape is the Escape key and a cut sequence is ignored.
func parseKey(buf []byte, final bool) (key cli.Key, n int, ok bool) {
	if len(buf) == 0 {
		return cli.Key{}, 0, false
	}
	c := buf[0]
	switch {
	case c == 0x1b:
		if len(buf) == 1 {
			return cli.Key{Kind: cli.KeyLeave}, 1, final
		}
		if buf[1] != '[' && buf[1] != 'O' {
			return cli.Key{Kind: cli.KeyLeave}, 1, true
		}
		// A control sequence ends with a byte from @ to ~.
		for i := 2; i < len(buf); i++ {
			if buf[i] >= 0x40 && buf[i] <= 0x7e {
				switch {
				case i == 2 && buf[i] == 'A':
					return cli.Key{Kind: cli.KeyUp}, 3, true
				case i == 2 && buf[i] == 'B':
					return cli.Key{Kind: cli.KeyDown}, 3, true
				}
				return cli.Key{Kind: cli.KeyOther}, i + 1, true
			}
		}
		return cli.Key{Kind: cli.KeyOther}, len(buf), final
	case c == 0x03, c == 0x04, c == 'q', c == 'Q':
		return cli.Key{Kind: cli.KeyLeave}, 1, true
	case c == '\r', c == '\n':
		return cli.Key{Kind: cli.KeyEnter}, 1, true
	case c >= '1' && c <= '9':
		return cli.Key{Kind: cli.KeyDigit, Digit: int(c - '0')}, 1, true
	case c == 'k':
		return cli.Key{Kind: cli.KeyUp}, 1, true
	case c == 'j':
		return cli.Key{Kind: cli.KeyDown}, 1, true
	}
	return cli.Key{Kind: cli.KeyOther}, 1, true
}

// terminalWidth is the width of the terminal on f in columns; 0 when f is
// no terminal.
func terminalWidth(f *os.File) int {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}
