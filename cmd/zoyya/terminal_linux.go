package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ioctlReadTermios  = syscall.TCGETS
	ioctlWriteTermios = syscall.TCSETS
)

// flushInput drops the input waiting on the terminal, as tcflush(fd,
// TCIFLUSH) does. It does not wait for the output to drain.
func flushInput(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
