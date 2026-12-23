//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package main

import (
	"errors"
	"os"

	"github.com/sgnd/zoyya/internal/cli"
)

// openKeys reads the picker's keys a line at a time: this system's terminal
// is not set up for single keys.
func openKeys(f *os.File) (cli.Keys, error) {
	if !isTerminal(f) {
		return nil, errors.New("standard input is not a terminal")
	}
	return newLineKeys(f), nil
}

// terminalWidth is not known here: the picker takes 80 columns.
func terminalWidth(*os.File) int { return 0 }
