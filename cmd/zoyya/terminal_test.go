//go:build linux || darwin

package main

import "testing"

// The positive case of the terminal check: the terminal side of a new pty
// is a terminal. Without it, a check that always says no passes every test.
func TestAPtyIsATerminal(t *testing.T) {
	if !isTerminal(openPTY(t)) {
		t.Error("the terminal side of a pty is a terminal")
	}
}
