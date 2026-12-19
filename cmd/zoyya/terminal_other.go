//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !windows

package main

// fdIsTerminal is false where there is no check: output is then the JSON
// envelope, which -o text turns off.
func fdIsTerminal(uintptr) bool { return false }
