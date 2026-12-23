//go:build darwin || freebsd || netbsd || openbsd

package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ioctlReadTermios  = syscall.TIOCGETA
	ioctlWriteTermios = syscall.TIOCSETA
)

// fread is the queue TIOCFLUSH drops: FREAD, the input.
const fread = 1

// flushInput drops the input waiting on the terminal, as tcflush(fd,
// TCIFLUSH) does. It does not wait for the output to drain.
func flushInput(fd int) error { return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fread) }
