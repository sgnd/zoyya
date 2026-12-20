package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"

	"github.com/sgnd/zoyya/internal/trust"
)

// ErrUntrusted is the refusal to read or write a file or folder that another
// account could change.
var ErrUntrusted = errors.New("untrusted path")

// TrustError says which path failed the trust check and why.
type TrustError struct {
	Path string
	Why  string
}

func (e *TrustError) Error() string { return e.Path + ": " + e.Why }

// Is makes a TrustError match ErrUntrusted.
func (e *TrustError) Is(target error) bool { return target == ErrUntrusted }

// facts is what the trust check reads of a file or folder.
type facts struct {
	mode fs.FileMode
	uid  uint32
	gid  uint32
}

// ownerOK reports whether uid may own a trusted path: root, or the owner the
// store was made for.
func ownerOK(uid, owner uint32) bool { return uid == 0 || uid == owner }

// checkFolder checks one folder of the path. above is true for the folders
// above the config or state folder: they follow the rule of internal/trust,
// the one the socket of zoyyad follows, so a folder both pass through gets
// one verdict. The config and state folders and those below them are
// stricter: no other account may write them, sticky or not. No folder may be
// a link: the links above the config folder were resolved when the store was
// made.
func checkFolder(path string, f facts, owner uint32, above bool) error {
	switch {
	case f.mode&fs.ModeSymlink != 0:
		return &TrustError{path, "is a symbolic link"}
	case !f.mode.IsDir():
		return &TrustError{path, "is not a folder"}
	case !ownerOK(f.uid, owner):
		return &TrustError{path, fmt.Sprintf("is owned by account %d, not root", f.uid)}
	case above:
		if why := trust.Above(trust.Folder{Mode: f.mode, Owner: f.uid, Group: f.gid}, owner, trust.SystemGroups(runtime.GOOS)); why != "" {
			return &TrustError{path, why}
		}
	case f.mode.Perm()&0o022 != 0:
		return &TrustError{path, "can be written by other accounts"}
	}
	return nil
}

// checkFile checks the file itself, read from the open handle.
func checkFile(path string, f facts, owner uint32) error {
	switch {
	case f.mode&fs.ModeSymlink != 0:
		return &TrustError{path, "is a symbolic link"}
	case !f.mode.IsRegular():
		return &TrustError{path, "is not a regular file"}
	case !ownerOK(f.uid, owner):
		return &TrustError{path, fmt.Sprintf("is owned by account %d, not root", f.uid)}
	case f.mode.Perm()&0o022 != 0:
		return &TrustError{path, "can be written by other accounts"}
	}
	return nil
}

// CheckFile runs the trust check of a file on its path: not a link, a regular
// file, owned by root or owner, and not writable by other accounts. The
// store checks the open handle when it reads; this is the look `zoyya doctor`
// takes at a file without reading it.
func CheckFile(path string, owner uint32) error {
	if err := supported(); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	f, err := factsOf(fi)
	if err != nil {
		return err
	}
	return checkFile(path, f, owner)
}

// CheckFolder runs the trust check of the store on dir and every folder above
// it: the walk the store takes before it reads or writes there, for `zoyya
// doctor`. A missing folder gives an error that matches fs.ErrNotExist.
func CheckFolder(dir string, owner uint32) error {
	if err := supported(); err != nil {
		return err
	}
	d, err := resolveDir(dir)
	if err != nil {
		return err
	}
	return walk(d, d, owner)
}
