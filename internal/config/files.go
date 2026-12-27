package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/rules"
)

// ErrTooLarge is the refusal of a file over its size limit.
var ErrTooLarge = errors.New("file too large")

// resolveDir makes p absolute and clean and resolves the links in the
// folders above it, such as /etc to /private/etc on macOS. The last part is
// kept as it is, so a link in place of the folder itself is refused later.
func resolveDir(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q is not an absolute path", p)
	}
	p = filepath.Clean(p)
	if p == filepath.Dir(p) {
		return "", fmt.Errorf("%q is the top of the file system", p)
	}
	parent, err := resolveExisting(filepath.Dir(p))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(p)), nil
}

// resolveExisting resolves the links of the longest part of p that exists.
func resolveExisting(p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, fs.ErrNotExist) || p == filepath.Dir(p) {
		return "", err
	}
	parent, err := resolveExisting(filepath.Dir(p))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(p)), nil
}

// walk checks dir and every folder above it, up to the top of the file
// system. The folders from strict down to dir must be strict: no sticky
// exception. It returns an error matching fs.ErrNotExist when dir is missing.
func walk(dir, strict string, owner uint32) error {
	for p := dir; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		f, err := factsOf(fi)
		if err != nil {
			return err
		}
		if err := checkFolder(p, f, owner, !within(p, strict)); err != nil {
			return err
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// within reports whether p is strict or below it.
func within(p, strict string) bool {
	rel, err := filepath.Rel(strict, p)
	return err == nil && rel != ".." && !filepath.IsAbs(rel) && (len(rel) < 3 || rel[:3] != ".."+string(filepath.Separator))
}

// stamp is what a poll compares to tell whether a file may have changed.
type stamp struct {
	info  fs.FileInfo
	facts facts
}

func stampOf(fi fs.FileInfo) (stamp, bool) {
	f, err := factsOf(fi)
	if err != nil {
		return stamp{}, false
	}
	return stamp{info: fi, facts: f}, true
}

func (a stamp) same(b stamp) bool {
	if a.info == nil || b.info == nil {
		return a.info == nil && b.info == nil
	}
	return os.SameFile(a.info, b.info) && a.info.Size() == b.info.Size() &&
		a.info.ModTime().Equal(b.info.ModTime()) && a.facts == b.facts
}

// readResult is one read of a file.
type readResult struct {
	data   []byte
	hash   string // sha256 of data, hex
	absent bool   // there is no file
	stamp  stamp
	err    error // the file is there and was not read
}

// readFile reads dir/name after the trust check, through os.Root, without
// following a link, from the open handle, and brings it to the format of
// this build.
func readFile(dir, strict, name string, max int64, owner uint32) readResult {
	r, fi := readTrusted(dir, strict, name, max, owner, false)
	if r.err != nil || r.absent {
		return r
	}
	data := r.data
	path := filepath.Join(dir, name)
	if !utf8.Valid(data) {
		return readResult{err: fmt.Errorf("%s: %w: not valid UTF-8", path, ErrInvalid)}
	}
	// The guard of the rule engine, before the format scan, a migration step
	// or a parser sees the bytes.
	if err := rules.CheckShape(data); err != nil {
		return readResult{err: fmt.Errorf("%s: %w: %w", path, ErrInvalid, err)}
	}
	v, err := formatOf(data)
	if err != nil {
		return readResult{err: fmt.Errorf("%s: %w", path, err)}
	}
	if data, err = migrate(data, v, Format, migrations); err != nil {
		return readResult{err: fmt.Errorf("%s: %w", path, err)}
	}
	st, _ := stampOf(fi)
	return readResult{data: data, hash: hashOf(data), stamp: st}
}

// readTrusted reads dir/name after the trust check, through os.Root, without
// following a link, from the open handle, up to max bytes. private refuses a
// file any other account can read.
func readTrusted(dir, strict, name string, max int64, owner uint32, private bool) (readResult, fs.FileInfo) {
	if err := walk(dir, strict, owner); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return readResult{absent: true}, nil
		}
		return readResult{err: err}, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return readResult{err: err}, nil
	}
	defer root.Close()
	path := filepath.Join(dir, name)
	li, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return readResult{absent: true}, nil
	}
	if err != nil {
		return readResult{err: err}, nil
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return readResult{err: &TrustError{path, "is a symbolic link"}}, nil
	}
	f, err := root.OpenFile(name, os.O_RDONLY|readFlags, 0)
	if err != nil {
		return readResult{err: err}, nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return readResult{err: err}, nil
	}
	if !os.SameFile(fi, li) {
		return readResult{err: &TrustError{path, "changed while it was opened"}}, nil
	}
	ff, err := factsOf(fi)
	if err != nil {
		return readResult{err: err}, nil
	}
	if err := checkFile(path, ff, owner); err != nil {
		return readResult{err: err}, nil
	}
	if private && ff.mode.Perm()&0o077 != 0 {
		return readResult{err: &TrustError{path, "can be read by other accounts"}}, nil
	}
	if fi.Size() > max {
		return readResult{err: fmt.Errorf("%s: %w: larger than %d bytes", path, ErrTooLarge, max)}, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return readResult{err: err}, nil
	}
	if int64(len(data)) > max {
		return readResult{err: fmt.Errorf("%s: %w: larger than %d bytes", path, ErrTooLarge, max)}, nil
	}
	return readResult{data: data}, fi
}

// statFile is the cheap look of a poll: the file's stamp, or none when there
// is no file. ok is false when the look failed and the file must be read.
func statFile(dir, name string) (stamp, bool) {
	fi, err := os.Lstat(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return stamp{}, true
	}
	if err != nil {
		return stamp{}, false
	}
	return stampOf(fi)
}

// The steps of an atomic write, for fault injection in tests.
const (
	stepCreate  = "create"
	stepWrite   = "write"
	stepSync    = "sync"
	stepRename  = "rename"
	stepSyncDir = "sync folder"
)

// errNotFlushed says that the new file is in place and the folder could not
// be flushed: the change stands, and a crash may still bring the old file back.
var errNotFlushed = errors.New("written, but the folder was not flushed")

// writeFile replaces dir/name with data in one step: a new file with a random
// name in the same folder, written and flushed, renamed over the old one, and
// the folder flushed. fault, when not nil, runs before each step and stops
// the write with its error.
func writeFile(dir, strict, name string, data []byte, perm fs.FileMode, owner uint32, fault func(string) error) error {
	if err := walk(dir, strict, owner); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	step := func(s string) error {
		if fault == nil {
			return nil
		}
		return fault(s)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:]) // crypto/rand.Read never fails
	tmp := "." + name + ".tmp-" + hex.EncodeToString(rnd[:])
	if err := step(stepCreate); err != nil {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if err := step(stepWrite); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := step(stepSync); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := step(stepRename); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	committed = true
	if err := step(stepSyncDir); err != nil {
		return fmt.Errorf("%w: %v", errNotFlushed, err)
	}
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("%w: %v", errNotFlushed, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("%w: %v", errNotFlushed, err)
	}
	return nil
}

// makeDir makes the last folder of dir with perm when it is missing, after
// the folders above it pass the trust check, and sets perm on it. A folder
// that is there is never changed: one with permission bits beyond perm is
// refused and left as it is, the rule the log holds its state folder to.
func makeDir(dir, strict string, perm fs.FileMode, owner uint32) error {
	parent := filepath.Dir(dir)
	if err := walk(parent, strict, owner); err != nil {
		return err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(dir)
	err = root.Mkdir(name, perm)
	switch {
	case err == nil:
		if err := chmodDir(root, name, perm); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrExist):
		return err
	default:
		fi, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if fi.IsDir() && fi.Mode().Perm()&^perm != 0 {
			return &TrustError{dir, fmt.Sprintf("has mode %04o, more than %04o; zoyyad changes the mode only of a folder it made",
				fi.Mode().Perm(), perm)}
		}
	}
	return walk(dir, strict, owner)
}

// chmodDir sets the mode of the folder name, which this process just made,
// through its open handle, after checking that the name is a folder and not
// a link: between a Mkdir and a chmod by name, another account could put a
// link in its place. A folder just made is empty; one with entries was moved
// to the name after the Mkdir, and is refused.
func chmodDir(root *os.Root, name string, perm fs.FileMode) error {
	path := filepath.Join(root.Name(), name)
	li, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return &TrustError{path, "is a symbolic link"}
	}
	if !li.IsDir() {
		return &TrustError{path, "is not a folder"}
	}
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(fi, li) {
		return &TrustError{path, "changed while it was opened"}
	}
	if entries, err := d.ReadDir(1); len(entries) > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return &TrustError{path, "holds entries, so this process did not make it"}
	}
	return d.Chmod(perm)
}

// hashOf is the content hash the store names a file by.
func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// pollEvery is how often Run looks at the files when no interval is given.
const pollEvery = 2 * time.Second
