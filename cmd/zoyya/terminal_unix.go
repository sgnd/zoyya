//go:build linux || darwin || freebsd || netbsd || openbsd

package main

import (
	"syscall"
	"unsafe"
)

// fdIsTerminal reports whether the file descriptor is a terminal: the ioctl
// that reads the terminal settings succeeds only on one. The character-device
// bit is not enough: /dev/null and every pty have it.
func fdIsTerminal(fd uintptr) bool {
	var termios [256]byte // far larger than any system's struct termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlReadTermios, uintptr(unsafe.Pointer(&termios[0])))
	return errno == 0
}
