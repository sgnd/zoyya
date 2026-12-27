package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFileRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Getuid())

	if _, err := ReadPrivate(dir, "managed.json", 1<<10, owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: err %v, want not exist", err)
	}
	if err := WritePrivate(dir, "managed.json", []byte("{}"), owner); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "managed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	got, err := ReadPrivate(dir, "managed.json", 1<<10, owner)
	if err != nil || string(got) != "{}" {
		t.Fatalf("read %q, %v", got, err)
	}

	t.Run("a file other accounts can read is refused", func(t *testing.T) {
		if err := os.Chmod(filepath.Join(dir, "managed.json"), 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(filepath.Join(dir, "managed.json"), 0o600)
		if _, err := ReadPrivate(dir, "managed.json", 1<<10, owner); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("err %v, want untrusted", err)
		}
	})
	t.Run("a file over the limit is refused", func(t *testing.T) {
		if _, err := ReadPrivate(dir, "managed.json", 1, owner); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err %v, want too large", err)
		}
	})
	t.Run("a link is refused", func(t *testing.T) {
		if err := os.Symlink(filepath.Join(dir, "managed.json"), filepath.Join(dir, "link.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPrivate(dir, "link.json", 1<<10, owner); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("err %v, want untrusted", err)
		}
	})
	t.Run("a folder other accounts can write is refused", func(t *testing.T) {
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		if err := WritePrivate(dir, "managed.json", []byte("{}"), owner); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("write: err %v, want untrusted", err)
		}
		if _, err := ReadPrivate(dir, "managed.json", 1<<10, owner); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("read: err %v, want untrusted", err)
		}
	})
}
