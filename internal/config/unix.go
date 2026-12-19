//go:build linux || darwin

package config

import (
	"errors"
	"io/fs"
	"syscall"
)

// readFlags open a file without waiting: a FIFO put in place of a config file
// must not stall the daemon before the check that refuses it.
const readFlags = syscall.O_NONBLOCK

func supported() error { return nil }

func factsOf(fi fs.FileInfo) (facts, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return facts{}, errors.New("the file information has no owner")
	}
	return facts{mode: fi.Mode(), uid: st.Uid, gid: st.Gid}, nil
}
