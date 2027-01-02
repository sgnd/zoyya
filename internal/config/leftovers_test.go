//go:build linux || darwin

package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

const leftName = "." + RulesFile + ".tmp-0123456789abcdef"

func there(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// Only the exact names of the store's own temporary files are taken.
func TestIsTempName(t *testing.T) {
	for name, want := range map[string]bool{
		leftName: true, "." + SettingsFile + ".tmp-ffffffffffffffff": true,
		tempName(RulesFile): true, tempName(SettingsFile): true,
		RulesFile: false, "rules.toml.tmp-0123456789abcdef": false,
		"." + RulesFile + ".tmp-0123456789abcde": false, "." + RulesFile + ".tmp-0123456789abcdef0": false,
		"." + RulesFile + ".tmp-0123456789ABCDEF": false, "." + RulesFile + ".tmp-0123456789abcdeg": false,
		"." + RulesFile + ".swp": false, ".other.toml.tmp-0123456789abcdef": false, "": false,
	} {
		if got := isTempName(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// A start removes what an interrupted write left in the config folder and
// beside the last good copies, and nothing else.
func TestAStartRemovesTheLeftoversOfAnInterruptedWrite(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.open()
	own := []string{
		filepath.Join(f.paths.Dir, leftName),
		filepath.Join(f.paths.State, LastGoodDir, "."+SettingsFile+".tmp-0123456789abcdef"),
	}
	for _, p := range own {
		if err := os.WriteFile(p, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.put("."+RulesFile+".swp", "an editor's file")
	s := f.open()
	for _, p := range own {
		if there(t, p) {
			t.Errorf("%s is still there after a start", p)
		}
	}
	if !there(t, filepath.Join(f.paths.Dir, "."+RulesFile+".swp")) || f.read(RulesFile) != denyCurl {
		t.Error("the start touched a file that is not a leftover")
	}
	if left := s.Leftovers(); len(left) != 0 {
		t.Errorf("leftovers %+v", left)
	}
}

// A link, a folder and a file others can write are not what zoyyad makes:
// they stay, the target of the link too, and are named with the reason.
func TestAStartLeavesWhatItDidNotMake(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.paths.Dir, leftName)
	folder := filepath.Join(f.paths.Dir, "."+RulesFile+".tmp-aaaaaaaaaaaaaaaa")
	open := filepath.Join(f.paths.Dir, "."+RulesFile+".tmp-bbbbbbbbbbbbbbbb")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(open, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o666); err != nil {
		t.Fatal(err)
	}
	left := f.open().Leftovers()
	if len(left) != 3 {
		t.Fatalf("leftovers %+v; want the link, the folder and the open file", left)
	}
	for _, l := range left {
		if !errors.Is(l.Err, ErrUntrusted) {
			t.Errorf("%s: %v; want the reason it stays", l.Path, l.Err)
		}
	}
	for _, p := range []string{link, folder, open, target} {
		if !there(t, p) {
			t.Errorf("%s was removed", p)
		}
	}
}

// A look removes nothing: a leftover made since the start is named, with no
// fault of its own, until the next start.
func TestLeftoversOnlyNames(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	f.put(leftName, "half")
	dir, err := filepath.EvalSymlinks(f.paths.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		left := s.Leftovers()
		if len(left) != 1 || left[0].Path != filepath.Join(dir, leftName) || left[0].Err != nil {
			t.Fatalf("leftovers %+v", left)
		}
	}
}

// In a folder other accounts can write nothing is taken away, and nothing
// is named.
func TestLeftoversTouchNothingInAFolderOthersCanWrite(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	f.put(leftName, "half")
	if err := os.Chmod(f.paths.Dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if left := leftovers(s.dir, s.dir, s.owner, true); len(left) != 0 || !there(t, filepath.Join(f.paths.Dir, leftName)) {
		t.Fatalf("leftovers %+v, the file is there: %v", left, there(t, filepath.Join(f.paths.Dir, leftName)))
	}
}
