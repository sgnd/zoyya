package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sgnd/zoyya/internal/trust"
)

// The files of the log are made and checked through the open state folder,
// never by a path another account could redirect. SQLite itself opens its
// files by path. That is safe because openFolder first checks that no
// account but root and Options.Owner can change any folder on that path:
// the folders above follow internal/trust, and the state folder belongs to
// root or Owner and gives no access to group or others. No other account
// can put a link or a file in it.

// ErrUntrusted is the refusal of a folder or file that another account
// could change, or of a link where a folder or file of the log belongs.
var ErrUntrusted = errors.New("untrusted path")

// ErrFileMode is the refusal of a database file or folder whose mode lets
// another account in.
var ErrFileMode = errors.New("wrong file mode")

// The modes of the state folder and of every file of the log.
const (
	folderMode fs.FileMode = 0o700
	fileMode   fs.FileMode = 0o600
)

// sideFiles are the files SQLite keeps beside the database: the write-ahead
// log, its index, and the rollback journal of a write before WAL mode is on.
var sideFiles = []string{FileName + "-wal", FileName + "-shm", FileName + "-journal"}

func untrusted(path, why string) error {
	return fmt.Errorf("%s %s: %w", path, why, ErrUntrusted)
}

// openFolder checks the folders above dir by the rule of internal/trust,
// then makes dir with mode 0700 or takes the one there, and opens it. It
// returns the open folder and its path with the links above it resolved.
// A folder already there must belong to root or owner and give group and
// others no access; otherwise it is refused and left as it is. Only a
// folder this call made gets its mode set, through its descriptor. made,
// when not nil, runs right after the Mkdir, where a test stands in for
// another process that swaps the folder.
func openFolder(dir string, owner uint32, made func()) (*os.Root, string, error) {
	if !filepath.IsAbs(dir) {
		return nil, "", fmt.Errorf("the log folder %q is not an absolute path", dir)
	}
	dir = filepath.Clean(dir)
	if filepath.Dir(dir) == dir {
		return nil, "", fmt.Errorf("the log folder %q is the top of the file system", dir)
	}
	parent, err := checkAbove(dir, owner)
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(dir)
	path := filepath.Join(parent, name)
	above, err := os.OpenRoot(parent)
	if err != nil {
		return nil, "", fmt.Errorf("the folder above %s: %w", path, err)
	}
	defer above.Close()
	err = above.Mkdir(name, folderMode)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, "", fmt.Errorf("making %s: %w", path, err)
	}
	isNew := err == nil
	if made != nil {
		made()
	}
	// Lstat first: os.Root follows a link that stays inside the parent.
	li, err := above.Lstat(name)
	if err != nil {
		return nil, "", fmt.Errorf("the log folder %s: %w", path, err)
	}
	if !li.IsDir() {
		return nil, "", untrusted(path, "is not a folder (a link or a file)")
	}
	root, err := above.OpenRoot(name)
	if err != nil {
		return nil, "", fmt.Errorf("opening %s: %w", path, err)
	}
	if err := checkFolder(root, path, li, owner, isNew); err != nil {
		_ = root.Close()
		return nil, "", err
	}
	return root, path, nil
}

// checkFolder checks the open state folder: it is the folder looked at (li),
// it belongs to root or owner, and its mode is 0700, set here only when the
// folder was just made, or one that gives group and others nothing. A
// folder just made must be empty.
func checkFolder(root *os.Root, path string, li fs.FileInfo, owner uint32, made bool) error {
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("opening %s: %w", path, err)
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return fmt.Errorf("the log folder %s: %w", path, err)
	}
	if !os.SameFile(li, fi) {
		return untrusted(path, "changed while it was opened")
	}
	f, err := factsOf(fi)
	if err != nil {
		return err
	}
	if f.Owner != 0 && f.Owner != owner {
		return untrusted(path, fmt.Sprintf("is owned by account %d, not root", f.Owner))
	}
	if !made {
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("%s: %w: mode %04o, want 0700; zoyyad changes the mode only of a folder it made", path, ErrFileMode, perm)
		}
		return nil
	}
	// A folder this call made is empty. One with entries was moved to the
	// name between the Mkdir and the look.
	if entries, err := d.ReadDir(1); len(entries) > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return untrusted(path, "holds entries, so this call did not make it")
	}
	if err := d.Chmod(folderMode); err != nil {
		return fmt.Errorf("setting the mode of %s: %w", path, err)
	}
	if fi, err = d.Stat(); err != nil {
		return fmt.Errorf("the log folder %s: %w", path, err)
	}
	if fi.Mode().Perm() != folderMode {
		return fmt.Errorf("%s: %w: mode %04o after it was set, want 0700", path, ErrFileMode, fi.Mode().Perm())
	}
	return nil
}

// checkAbove holds every folder above dir to the rule of internal/trust,
// with owner as the account besides root: no other account may rename what
// is in them. It walks the path as written and with its links resolved (on
// macOS /var is a link to /private/var), and returns the folder above dir
// with its links resolved.
func checkAbove(dir string, owner uint32) (string, error) {
	parent := filepath.Dir(dir)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("the folders above %s: %w", dir, err)
	}
	for _, start := range []string{parent, resolved} {
		for p := start; ; p = filepath.Dir(p) {
			fi, err := os.Lstat(p)
			if err != nil {
				return "", fmt.Errorf("a folder above the log: %w", err)
			}
			f, err := factsOf(fi)
			if err != nil {
				return "", err
			}
			if why := trust.Above(f, owner, trust.SystemGroups(runtime.GOOS)); why != "" {
				return "", untrusted(p, "above the log "+why)
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return resolved, nil
}

// checkFiles checks the database and the files beside it, those that
// exist: a regular file, not a link, owned by root or owner, mode 0600.
func checkFiles(root *os.Root, owner uint32) error {
	for _, name := range append([]string{FileName}, sideFiles...) {
		p := filepath.Join(root.Name(), name)
		fi, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return untrusted(p, "is not a regular file (a link or something else)")
		}
		f, err := factsOf(fi)
		if err != nil {
			return err
		}
		if f.Owner != 0 && f.Owner != owner {
			return untrusted(p, fmt.Sprintf("is owned by account %d, not root", f.Owner))
		}
		if fi.Mode().Perm() != fileMode {
			return fmt.Errorf("%s: %w: mode %04o, want 0600", p, ErrFileMode, fi.Mode().Perm())
		}
	}
	return nil
}

// makeFile makes the empty file name in root with mode 0600, set through
// its descriptor whatever the umask. A file already there gives an error
// that matches fs.ErrExist and is left as it is.
func makeFile(root *os.Root, name string) error {
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return err
	}
	if err := f.Chmod(fileMode); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// createDatabase makes an empty database file with mode 0600 when there is
// none, so SQLite never makes it with the process's umask.
func createDatabase(root *os.Root) error {
	if err := makeFile(root, FileName); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}
