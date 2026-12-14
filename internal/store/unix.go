//go:build linux || darwin

package store

import (
	"errors"
	"io/fs"
	"syscall"
)

func ownerOf(fi fs.FileInfo) (uint32, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("the file information has no owner")
	}
	return st.Uid, nil
}
