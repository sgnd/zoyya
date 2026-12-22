//go:build unix

package service

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/sgnd/zoyya/internal/trust"
	"golang.org/x/sys/unix"
)

// targetError is a folder the install would write into, or one above it,
// that another account could change.
type targetError struct{ folder, why string }

func (e *targetError) Error() string {
	return e.folder + ", where the install puts zoyya, " + e.why
}

// maxProgram bounds the bytes read of one program of an archive.
const maxProgram = 512 << 20

// readArchive reads the two programs of an unpacked archive: self, the
// running zoyya, and zoyyad beside it. root copies them into the system, so
// no account but root and the owner of their folder may have changed them,
// and what is checked is what is read:
//
//   - every folder above theirs, as written and with links resolved, holds
//     to the rule of internal/trust (no other account may rename what is in
//     it; a sticky folder such as /tmp passes);
//   - their folder is opened once, without following a link, and checked
//     through that descriptor: root's or one account's, closed to writes by
//     group and others;
//   - each program is opened from that descriptor without following a link,
//     checked through its own descriptor (a regular file of root or that
//     account, closed to writes by group and others) and read from it.
//
// A zoyyad that is not there is fs.ErrNotExist.
func readArchive(self string) (cmd, daemon []byte, err error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(self))
	if err != nil {
		return nil, nil, err
	}
	df, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("opening %s: %w", dir, err)
	}
	defer df.Close()
	owner, err := ownerOf(df, dir, true)
	if err != nil {
		return nil, nil, err
	}
	if err := checkAbove(filepath.Dir(self), dir, owner); err != nil {
		return nil, nil, err
	}
	cmd, err = readAt(df, dir, filepath.Base(self), owner)
	if err != nil {
		return nil, nil, err
	}
	daemon, err = readAt(df, dir, "zoyyad", owner)
	if err != nil {
		return nil, nil, err
	}
	return cmd, daemon, nil
}

// ownerOf checks the file f at path through its descriptor: a folder when
// dir, else a regular file; root's or owner's (any owner when dir: the
// folder's owner is the account the rest is held to); no write by group or
// others. It returns the owner.
func ownerOf(f *os.File, path string, dir bool) (uint32, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return 0, fmt.Errorf("%s has no owner the system reports", path)
	case dir && !fi.IsDir(), !dir && !fi.Mode().IsRegular():
		return 0, fmt.Errorf("%s is not a regular file or folder", path)
	case fi.Mode().Perm()&0o022 != 0:
		return 0, fmt.Errorf("%s can be changed by other accounts (mode %04o)", path, fi.Mode().Perm())
	}
	return st.Uid, nil
}

// checkAbove holds every folder above the archive's folder to the rule of
// internal/trust, with owner as the account besides root: the path as
// written (written) and with its links resolved (resolved).
func checkAbove(written, resolved string, owner uint32) error {
	for _, start := range []string{filepath.Dir(written), filepath.Dir(resolved)} {
		for p := start; ; p = filepath.Dir(p) {
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("%s has no owner the system reports", p)
			}
			f := trust.Folder{Mode: fi.Mode(), Owner: st.Uid, Group: st.Gid}
			if why := trust.Above(f, owner, trust.SystemGroups(runtime.GOOS)); why != "" {
				return fmt.Errorf("%s, above the archive's folder, %s", p, why)
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return nil
}

// readAt opens name in the folder df without following a link, checks it
// through its descriptor and reads it from there.
func readAt(df *os.File, dir, name string, owner uint32) ([]byte, error) {
	path := filepath.Join(dir, name)
	fd, err := unix.Openat(int(df.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	got, err := ownerOf(f, path, false)
	if err != nil {
		return nil, err
	}
	if got != 0 && got != owner {
		return nil, fmt.Errorf("%s is owned by account %d, not by the owner of its folder", path, got)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxProgram+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxProgram {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxProgram)
	}
	return b, nil
}

// checkTargets holds the folders an install from an archive writes into,
// and every folder above them, to the rule of internal/trust, with the
// account that runs the install (root) as the only one besides root: no
// other account may rename what is in them, or it could put its own zoyya
// where root runs it. A folder not made yet is judged by the nearest one
// above it that is there. root is put in front of every path, as in
// Manager.
func checkTargets(root string, targets []string) error {
	account := uint32(os.Geteuid())
	for _, t := range targets {
		for p := filepath.Join(root, filepath.Dir(t)); ; p = filepath.Dir(p) {
			fi, err := os.Lstat(p)
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case err != nil:
				return err
			default:
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok {
					return &targetError{folder: p, why: "has no owner the system reports"}
				}
				f := trust.Folder{Mode: fi.Mode(), Owner: st.Uid, Group: st.Gid}
				if why := trust.Above(f, account, trust.SystemGroups(runtime.GOOS)); why != "" {
					return &targetError{folder: p, why: why}
				}
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return nil
}
