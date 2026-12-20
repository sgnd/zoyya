//go:build linux || darwin

package store

import (
	"errors"
	"io/fs"
	"syscall"

	"github.com/sgnd/zoyya/internal/trust"
)

// factsOf is what the checks read of a file or folder: its mode, owner and
// group.
func factsOf(fi fs.FileInfo) (trust.Folder, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return trust.Folder{}, errors.New("the file information has no owner")
	}
	return trust.Folder{Mode: fi.Mode(), Owner: st.Uid, Group: st.Gid}, nil
}
