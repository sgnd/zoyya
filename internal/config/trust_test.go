//go:build linux || darwin

package config

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
)

// refusedAtStart opens a store over a rules file the trust check refuses and
// checks that nothing of the file is in force and the reason is named.
func refusedAtStart(t *testing.T, f *fixture, why string) *Store {
	t.Helper()
	s := f.open()
	snap := s.Current()
	if got := snap.Local(); len(got.Rules) != 0 || got.Mode != "" {
		t.Fatalf("a refused file is in force: %+v", got)
	}
	st := state(t, snap, RulesFile)
	if st.From != FromDefault || !problemsHave(st, why) {
		t.Fatalf("state %+v; want the defaults and a problem with %q", st, why)
	}
	return s
}

// Every file the store reads passes the guard of the rule engine before the
// format scan, a migration step or a parser sees it.
func TestReadFileRunsTheGuardFirst(t *testing.T) {
	f := newFixture(t)
	for name, content := range map[string]string{
		RulesFile:    "a.b.c.d.e.f.g.h.i = \"x\"\n",
		SettingsFile: "x = " + strings.Repeat("[", 9) + strings.Repeat("]", 9) + "\n",
	} {
		f.put(name, content)
		dir := f.open().dir
		r := readFile(dir, dir, name, MaxSettingsBytes, f.owner)
		var le *rules.LimitError
		if !errors.As(r.err, &le) || r.data != nil {
			t.Fatalf("%s: err %v, %d bytes; want a rules.LimitError and no data", name, r.err, len(r.data))
		}
	}
}

func TestSymlinkedRulesFileIsRefused(t *testing.T) {
	f := newFixture(t)
	target := filepath.Join(t.TempDir(), "elsewhere.toml")
	putFile(t, target, denyCurl)
	f.put(SettingsFile, "") // makes the folder
	if err := os.Symlink(target, filepath.Join(f.paths.Dir, RulesFile)); err != nil {
		t.Fatal(err)
	}
	refusedAtStart(t, f, "symbolic link")
}

func TestSymlinkInsideTheFolderIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put("real.toml", denyCurl)
	if err := os.Symlink("real.toml", filepath.Join(f.paths.Dir, RulesFile)); err != nil {
		t.Fatal(err)
	}
	refusedAtStart(t, f, "symbolic link")
}

func TestSymlinkedConfigFolderIsRefused(t *testing.T) {
	f := newFixture(t)
	real := filepath.Join(t.TempDir(), "real")
	putFile(t, filepath.Join(real, RulesFile), denyCurl)
	if err := os.Symlink(real, f.paths.Dir); err != nil {
		t.Fatal(err)
	}
	refusedAtStart(t, f, "symbolic link")
}

func TestFolderSwappedForALinkAfterStartIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	real := filepath.Join(t.TempDir(), "real")
	putFile(t, filepath.Join(real, RulesFile), "mode = \"silent-allow\"\n")
	if err := os.Rename(f.paths.Dir, f.paths.Dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, f.paths.Dir); err != nil {
		t.Fatal(err)
	}
	snap := s.Reload(context.Background())
	if snap.Mode() != rules.ModeSilentDeny {
		t.Fatalf("mode %s after the folder became a link; want silent-deny kept", snap.Mode())
	}
	if st := state(t, snap, RulesFile); st.From != FromKept || !problemsHave(st, "symbolic link") {
		t.Fatalf("state %+v", st)
	}
}

func TestGroupOrWorldWritableFileIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			f := newFixture(t)
			f.put(RulesFile, denyCurl)
			if err := os.Chmod(filepath.Join(f.paths.Dir, RulesFile), mode); err != nil {
				t.Fatal(err)
			}
			refusedAtStart(t, f, "written by other accounts")
		})
	}
}

func TestGroupOrWorldWritableFolderIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o775, 0o757, 0o777 | os.ModeSticky} {
		t.Run(mode.String(), func(t *testing.T) {
			f := newFixture(t)
			f.put(RulesFile, denyCurl)
			if err := os.Chmod(f.paths.Dir, mode); err != nil {
				t.Fatal(err)
			}
			refusedAtStart(t, f, "written by other accounts")
		})
	}
}

func TestWritableFolderAboveIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	above := filepath.Dir(f.paths.Dir)
	if err := os.Chmod(above, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(above, 0o700) })
	refusedAtStart(t, f, "written by every account")
}

func TestWrongOwnerIsRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root owns a trusted path whatever the owner option says")
	}
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	f.owner++ // the files belong to the test's account, not to this one
	refusedAtStart(t, f, "owned by account")
}

func TestFIFOInPlaceOfRulesFileIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put(SettingsFile, "")
	if err := syscall.Mkfifo(filepath.Join(f.paths.Dir, RulesFile), 0o644); err != nil {
		t.Skip("no FIFO here:", err)
	}
	refusedAtStart(t, f, "not a regular file")
}

func TestTrustRules(t *testing.T) {
	const (
		me    = 501
		staff = 20 // a group of people, not of the system
		wheel = 0  // a system group on Linux and macOS
	)
	cases := []struct {
		name  string
		check func() error
		ok    bool
	}{
		{"file of root", func() error { return checkFile("f", facts{0o644, 0, wheel}, me) }, true},
		{"file of the owner", func() error { return checkFile("f", facts{0o600, me, staff}, me) }, true},
		{"file of another account", func() error { return checkFile("f", facts{0o644, 777, staff}, me) }, false},
		{"group-writable file", func() error { return checkFile("f", facts{0o664, 0, wheel}, me) }, false},
		{"world-writable file", func() error { return checkFile("f", facts{0o646, 0, wheel}, me) }, false},
		{"folder as file", func() error { return checkFile("f", facts{fs.ModeDir | 0o755, 0, wheel}, me) }, false},
		{"link as file", func() error { return checkFile("f", facts{fs.ModeSymlink | 0o777, 0, wheel}, me) }, false},
		{"folder of root", func() error { return checkFolder("d", facts{fs.ModeDir | 0o755, 0, wheel}, me, false) }, true},
		{"folder of another account", func() error { return checkFolder("d", facts{fs.ModeDir | 0o755, 777, staff}, me, true) }, false},
		{"sticky folder of root above", func() error {
			return checkFolder("d", facts{fs.ModeDir | fs.ModeSticky | 0o777, 0, wheel}, me, true)
		}, true},
		{"sticky folder of root as the config folder", func() error {
			return checkFolder("d", facts{fs.ModeDir | fs.ModeSticky | 0o777, 0, wheel}, me, false)
		}, false},
		// The rule of the socket: a sticky folder above of the account the
		// store runs for lets no other account rename what is in it.
		{"sticky folder of the owner above", func() error {
			return checkFolder("d", facts{fs.ModeDir | fs.ModeSticky | 0o777, me, staff}, me, true)
		}, true},
		{"writable folder above without sticky", func() error { return checkFolder("d", facts{fs.ModeDir | 0o777, 0, wheel}, me, true) }, false},
		// The rule of the socket: a folder of root above may be writable by a
		// system group, as macOS ships /private/var/run.
		{"folder of root above, writable by a system group", func() error {
			return checkFolder("d", facts{fs.ModeDir | 0o775, 0, wheel}, me, true)
		}, true},
		{"folder of root above, writable by another group", func() error {
			return checkFolder("d", facts{fs.ModeDir | 0o775, 0, staff}, me, true)
		}, false},
		{"folder of the owner above, writable by a system group", func() error {
			return checkFolder("d", facts{fs.ModeDir | 0o775, me, wheel}, me, true)
		}, false},
		{"config folder writable by a system group", func() error {
			return checkFolder("d", facts{fs.ModeDir | 0o775, 0, wheel}, me, false)
		}, false},
		{"link as folder", func() error { return checkFolder("d", facts{fs.ModeSymlink | 0o777, 0, wheel}, me, true) }, false},
		{"file as folder", func() error { return checkFolder("d", facts{0o755, 0, wheel}, me, true) }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.check()
			if (err == nil) != c.ok {
				t.Fatalf("err %v; want ok=%v", err, c.ok)
			}
			if err != nil && !errors.Is(err, ErrUntrusted) {
				t.Fatalf("%v does not match ErrUntrusted", err)
			}
		})
	}
}

func TestNewRefusesARelativePath(t *testing.T) {
	_, err := New(context.Background(), Options{Paths: Paths{Dir: "etc/zoyya", State: "/var/lib/zoyya"},
		Record: (&recorder{}).record})
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err %v", err)
	}
}

func TestOversizedFileIsRefused(t *testing.T) {
	cases := []struct {
		name, file string
		size       int
	}{
		{"rules", RulesFile, rules.MaxFileBytes + 1},
		{"settings", SettingsFile, MaxSettingsBytes + 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			// A comment: valid TOML, so only the size refuses it.
			f.put(c.file, "#"+strings.Repeat("x", c.size-2)+"\n")
			snap := f.open().Current()
			if st := state(t, snap, c.file); st.From != FromDefault || !problemsHave(st, "larger than") {
				t.Fatalf("state %+v", st)
			}
		})
	}
}

func TestNewerFormatIsRefused(t *testing.T) {
	for _, file := range []string{RulesFile, SettingsFile} {
		t.Run(file, func(t *testing.T) {
			f := newFixture(t)
			f.put(file, "format = 2\n")
			snap := f.open().Current()
			st := state(t, snap, file)
			if st.From != FromDefault || !problemsHave(st, "format 2") || !problemsHave(st, "update Zoyya") {
				t.Fatalf("state %+v", st)
			}
		})
	}
}
