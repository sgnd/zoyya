//go:build linux || darwin

package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A service manager may start zoyyad with any umask. The folder the log
// makes is 0700 and every file 0600 under a umask that takes the owner's
// write (0277) and under one that takes nothing (0).
func TestModesHoldUnderAnyUmask(t *testing.T) {
	for _, mask := range []int{0o277, 0o000} {
		t.Run(fs.FileMode(mask).String(), func(t *testing.T) {
			o := options(t)
			old := syscall.Umask(mask)
			s, err := Open(context.Background(), o)
			if err == nil {
				write(t, s, 2)
				err = s.Close()
			}
			syscall.Umask(old)
			if err != nil {
				t.Fatal(err)
			}
			if fi, err := os.Lstat(o.Dir); err != nil || fi.Mode().Perm() != 0o700 {
				t.Fatalf("folder: %v %v; want 0700", fi, err)
			}
			for _, name := range []string{FileName, FileName + "-wal", FileName + "-shm"} {
				fi, err := os.Lstat(filepath.Join(o.Dir, name))
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil || fi.Mode().Perm() != 0o600 {
					t.Errorf("%s: %v %v; want 0600", name, fi, err)
				}
			}
		})
	}
}

// A folder already there with access for group or others is refused and
// keeps its mode: the log sets a mode only on a folder it made.
func TestAnExistingFolderIsCheckedNotChanged(t *testing.T) {
	o := options(t)
	if err := os.Mkdir(o.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(o.Dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(context.Background(), o); !errors.Is(err, ErrFileMode) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("Open = %v; want %v", err, ErrFileMode)
	}
	if fi, err := os.Lstat(o.Dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("folder: %v %v; want it left at 0750", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(o.Dir, FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a database was made in the refused folder: %v", err)
	}
}

// A folder of the same owner moved to the name right after the Mkdir counts
// as made. It holds entries, which a folder Open made cannot: it is refused,
// keeps its mode, and gets no database.
func TestAFolderSwappedInRightAfterTheMkdirIsRefused(t *testing.T) {
	o := options(t)
	base := filepath.Dir(o.Dir)
	other := filepath.Join(base, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(other, 0o750); err != nil {
		t.Fatal(err)
	}
	swapped := false
	o.folderMade = func() {
		if err := os.Rename(o.Dir, filepath.Join(base, "made")); err != nil {
			t.Error(err)
			return
		}
		if err := os.Rename(other, o.Dir); err != nil {
			t.Error(err)
			return
		}
		swapped = true
	}
	s, err := Open(context.Background(), o)
	if s != nil {
		_ = s.Close()
	}
	if !swapped {
		t.Fatal("the folder was not swapped")
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Open = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Lstat(o.Dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("the folder swapped in: %v %v; want it left at 0750", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(o.Dir, FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a database was made in the swapped folder: %v", err)
	}
}

// A link in place of the state folder is refused and not followed: nothing
// is made in the folder it points at, and its mode stays.
func TestALinkInPlaceOfTheFolderIsRefused(t *testing.T) {
	o := options(t)
	target := filepath.Join(filepath.Dir(o.Dir), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, o.Dir); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(context.Background(), o); !errors.Is(err, ErrUntrusted) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("Open = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Lstat(target); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("the link's target changed: %v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(target, FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a database was made behind the link: %v", err)
	}
}

// A link in place of a file SQLite keeps beside the database is refused
// before SQLite opens it, as a link in place of the database is.
func TestALinkInPlaceOfAJournalIsRefused(t *testing.T) {
	for _, name := range []string{FileName + "-wal", FileName + "-shm", FileName + "-journal"} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			s := open(t, o)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "elsewhere")
			p := filepath.Join(o.Dir, name)
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(context.Background(), o); !errors.Is(err, ErrUntrusted) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("Open = %v; want %v", err, ErrUntrusted)
			}
			if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the link was followed: %v", err)
			}
		})
	}
}

// The folders above follow the one rule of internal/trust: a folder above
// that its group can write is refused, a sticky one is accepted.
func TestTheFoldersAboveFollowTheTrustRule(t *testing.T) {
	t.Run("writable by its group", func(t *testing.T) {
		o := options(t)
		if err := os.Chmod(filepath.Dir(o.Dir), 0o770); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(context.Background(), o); !errors.Is(err, ErrUntrusted) {
			if s != nil {
				_ = s.Close()
			}
			t.Fatalf("Open = %v; want %v", err, ErrUntrusted)
		}
		if _, err := os.Lstat(o.Dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the folder was made: %v", err)
		}
	})
	t.Run("sticky", func(t *testing.T) {
		o := options(t)
		if err := os.Chmod(filepath.Dir(o.Dir), 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		s := open(t, o)
		write(t, s, 1)
	})
}

// SQLite keeps its sorts and statement journals in memory, so it makes no
// temporary file outside the checked folder, on either kind of connection.
func TestNoTemporaryFileOnDisk(t *testing.T) {
	s := open(t, options(t))
	for name, q := range map[string]func() (int, error){
		"writer": func() (int, error) {
			var v int
			return v, s.w.QueryRow("PRAGMA temp_store").Scan(&v)
		},
		"reader": func() (int, error) {
			var v int
			return v, s.r.QueryRow("PRAGMA temp_store").Scan(&v)
		},
	} {
		v, err := q()
		if err != nil || v != 2 {
			t.Errorf("%s: temp_store = %d %v; want 2 (MEMORY)", name, v, err)
		}
	}
}

// A copy left from an earlier migration stops the next one and is left as
// it is; the database keeps its version.
func TestAMigrationDoesNotOverwriteACopyThere(t *testing.T) {
	o := options(t)
	o.migrations = []migration{{1, schemaV1}}
	s := open(t, o)
	write(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(o.Dir, FileName+"-v1")
	if err := os.WriteFile(backup, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.migrations = []migration{{1, schemaV1}, {2, "CREATE TABLE extra (x INTEGER) STRICT;"}}
	if s, err := Open(context.Background(), o); !errors.Is(err, fs.ErrExist) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("Open = %v; want the copy there named", err)
	}
	if b, err := os.ReadFile(backup); err != nil || string(b) != "kept" {
		t.Fatalf("the copy changed: %q %v", b, err)
	}
	var v int
	if err := raw(t, o.Dir).QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Fatalf("version %d %v; want 1", v, err)
	}
}
