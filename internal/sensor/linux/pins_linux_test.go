package linux

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPinFolderIsMadeRootsAlone(t *testing.T) {
	parent := t.TempDir()
	// A umask that takes the owner's write bit: the folder still ends 0700.
	old := syscall.Umask(0o200)
	defer syscall.Umask(old)
	if err := pinFolder(parent, "zoyya", uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(parent, "zoyya"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v, %v", fi.Mode(), err)
	}
	// A second start takes the folder it made.
	if err := pinFolder(parent, "zoyya", uint32(os.Geteuid())); err != nil {
		t.Fatalf("second start: %v", err)
	}
}

func TestPinFolderRefusesAFolderOthersCouldChange(t *testing.T) {
	me := uint32(os.Geteuid())
	for name, c := range map[string]struct {
		setup func(t *testing.T, p string)
		owner uint32
	}{
		"a wider mode":  {func(t *testing.T, p string) { mkdir(t, p, 0o755) }, me},
		"group access":  {func(t *testing.T, p string) { mkdir(t, p, 0o710) }, me},
		"another owner": {func(t *testing.T, p string) { mkdir(t, p, 0o700) }, me + 1},
		"a link": {func(t *testing.T, p string) {
			target := t.TempDir()
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}, me},
		"a file": {func(t *testing.T, p string) {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, me},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			p := filepath.Join(parent, "zoyya")
			c.setup(t, p)
			before, _ := os.Lstat(p)
			err := pinFolder(parent, "zoyya", c.owner)
			if !errors.Is(err, ErrPinFolder) {
				t.Fatalf("got %v, want ErrPinFolder", err)
			}
			after, _ := os.Lstat(p)
			if before.Mode() != after.Mode() {
				t.Fatalf("the refused folder was changed: %v to %v", before.Mode(), after.Mode())
			}
		})
	}
}

func mkdir(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(p, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// Where no bpf file system is mounted, the pin folder is a doctor line, not
// a refusal to start.
func TestPinFolderWithoutABPFFileSystemIsALine(t *testing.T) {
	c, err := MakePinFolder(filepath.Join(t.TempDir(), "zoyya"))
	if err != nil || c.Name != pinCheck || c.Fix == "" {
		t.Fatalf("%+v, %v", c, err)
	}
}
