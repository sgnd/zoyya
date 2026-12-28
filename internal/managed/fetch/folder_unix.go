//go:build unix

package fetch

import (
	"errors"
	"os"
	"syscall"

	"github.com/sgnd/zoyya/internal/trust"
)

// folderOf reads the owner, group and mode of dir. A link is refused.
func folderOf(dir string) (trust.Folder, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return trust.Folder{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fi.Mode()&os.ModeSymlink != 0 {
		return trust.Folder{}, errors.New("not a plain folder")
	}
	return trust.Folder{Mode: fi.Mode(), Owner: st.Uid, Group: st.Gid}, nil
}
