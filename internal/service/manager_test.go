package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
)

// fakeSystem stands in for systemctl and journalctl: it records each
// command, answers is-active from active, and fails a command named in fail.
type fakeSystem struct {
	mu     sync.Mutex
	active bool
	ran    []string
	fail   map[string]error
	lines  [][]byte
}

func (f *fakeSystem) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := strings.Join(append([]string{name}, args...), " ")
	f.ran = append(f.ran, cmd)
	if err := f.fail[cmd]; err != nil {
		return nil, err
	}
	switch {
	case cmd == "systemctl is-active "+UnitName:
		if f.active {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit status 3")
	case cmd == "systemctl start "+UnitName, cmd == "systemctl restart "+UnitName:
		f.active = true
	case cmd == "systemctl disable --now "+UnitName:
		f.active = false
	}
	return nil, nil
}

func (f *fakeSystem) Lines(_ context.Context, each func([]byte) error, name string, args ...string) error {
	f.mu.Lock()
	f.ran = append(f.ran, strings.Join(append([]string{name}, args...), " "))
	lines := f.lines
	f.mu.Unlock()
	for _, l := range lines {
		if err := each(l); err != nil {
			return err
		}
	}
	return nil
}

// changes are the commands that change the system: every one but is-active.
func (f *fakeSystem) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var cs []string
	for _, c := range f.ran {
		if !strings.Contains(c, " is-active ") {
			cs = append(cs, c)
		}
	}
	return cs
}

func (f *fakeSystem) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = nil
}

// put writes a file under root, making its folders.
func put(t *testing.T, root, p, content string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func there(root, p string) bool {
	_, err := os.Lstat(filepath.Join(root, p))
	return err == nil
}

// unpacked is the folder of an unpacked archive: zoyya and zoyyad side by
// side. It returns the path of zoyya.
func unpacked(t *testing.T, daemon string) string {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, "zoyya", "the command line", 0o755)
	put(t, dir, "zoyyad", daemon, 0o755)
	return filepath.Join(dir, "zoyya")
}

func wantCode(t *testing.T, oe *out.Error, code out.Code) {
	t.Helper()
	if oe == nil || oe.Code != string(code) {
		t.Fatalf("got %+v, want %s", oe, code)
	}
}

func TestInstallFromThePackageEnablesAndStartsItsUnit(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	m := Manager{Root: root, Sys: sys}
	res, oe := m.Install(context.Background(), false)
	if oe != nil {
		t.Fatal(oe)
	}
	if res.Layout != Packaged || len(res.Wrote) != 0 || !res.Running || res.Restarted {
		t.Fatalf("result %+v", res)
	}
	want := []string{"systemctl enable " + UnitName, "systemctl start " + UnitName}
	if got := sys.changes(); !slices.Equal(got, want) {
		t.Fatalf("ran %q, want %q", got, want)
	}
	// A second run starts nothing new and writes nothing.
	sys.reset()
	res, oe = m.Install(context.Background(), false)
	if oe != nil || res.Restarted || len(res.Wrote) != 0 {
		t.Fatalf("second run: %+v, %v", res, oe)
	}
	if got := sys.changes(); slices.Contains(got, "systemctl restart "+UnitName) || slices.Contains(got, "systemctl daemon-reload") {
		t.Fatalf("second run ran %q", got)
	}
}

func TestInstallFromAnArchiveCopiesTheFilesAndWritesTheUnit(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	self := unpacked(t, "daemon v1")
	m := Manager{Root: root, Sys: sys, Self: self}
	res, oe := m.Install(context.Background(), false)
	if oe != nil {
		t.Fatal(oe)
	}
	if res.Layout != Archive || !slices.Equal(res.Wrote, []string{LocalCommand, LocalDaemon, LocalUnit, LocalPolicy}) || !res.Running {
		t.Fatalf("result %+v", res)
	}
	for p, want := range map[string]struct {
		content string
		mode    os.FileMode
	}{
		LocalCommand: {"the command line", 0o755},
		LocalDaemon:  {"daemon v1", 0o755},
		LocalUnit:    {archiveUnit(), 0o644},
		LocalPolicy:  {presence.Policy(), 0o644},
	} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil || string(b) != want.content {
			t.Errorf("%s: %q, %v", p, b, err)
		}
		if fi, err := os.Stat(filepath.Join(root, p)); err != nil || fi.Mode().Perm() != want.mode {
			t.Errorf("%s: mode %v, want %v", p, fi.Mode().Perm(), want.mode)
		}
	}
	if !strings.Contains(archiveUnit(), "ExecStart="+LocalDaemon+"\n") {
		t.Error("the unit of an archive does not run the local daemon")
	}
	want := []string{"systemctl daemon-reload", "systemctl enable " + UnitName, "systemctl start " + UnitName}
	if got := sys.changes(); !slices.Equal(got, want) {
		t.Fatalf("ran %q, want %q", got, want)
	}
	if m.Layout() != Archive {
		t.Fatalf("layout %q after the install", m.Layout())
	}
	entries, _ := os.ReadDir(filepath.Join(root, filepath.Dir(LocalDaemon)))
	if len(entries) != 1 {
		t.Fatalf("the daemon's folder holds %d files; a temporary file was left", len(entries))
	}
}

// A second install from the same archive changes nothing; one from a newer
// archive writes the new daemon and restarts zoyyad on it.
func TestInstallAgainWritesOnlyWhatChangedAndRestarts(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	sys.reset()
	res, oe := m.Install(context.Background(), false)
	if oe != nil || len(res.Wrote) != 0 || res.Restarted {
		t.Fatalf("same archive: %+v, %v", res, oe)
	}
	m.Self = unpacked(t, "daemon v2")
	sys.reset()
	res, oe = m.Install(context.Background(), false)
	if oe != nil {
		t.Fatal(oe)
	}
	if !slices.Equal(res.Wrote, []string{LocalDaemon}) || !res.Restarted {
		t.Fatalf("newer archive: %+v", res)
	}
	if got := sys.changes(); !slices.Contains(got, "systemctl restart "+UnitName) || !slices.Contains(got, "systemctl daemon-reload") {
		t.Fatalf("newer archive ran %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(root, LocalDaemon)); string(b) != "daemon v2" {
		t.Fatalf("daemon %q", b)
	}
}

// zoyya run from where an archive install put it finds no zoyyad beside it,
// and the install enables and starts what is there.
func TestInstallFromTheInstalledCopyStartsWhatIsThere(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	sys.active = false
	m.Self = filepath.Join(t.TempDir(), "zoyya") // no zoyyad beside it
	res, oe := m.Install(context.Background(), false)
	if oe != nil || res.Layout != Archive || len(res.Wrote) != 0 || !res.Running {
		t.Fatalf("%+v, %v", res, oe)
	}
}

func TestInstallWithNoDaemonAnywhereIsServiceMissing(t *testing.T) {
	sys := &fakeSystem{}
	m := Manager{Root: t.TempDir(), Sys: sys, Self: filepath.Join(t.TempDir(), "zoyya")}
	_, oe := m.Install(context.Background(), false)
	wantCode(t, oe, out.ServiceMissing)
	if got := sys.changes(); len(got) != 0 {
		t.Fatalf("ran %q", got)
	}
}

// A package installed over an install from an archive takes the archive's
// files away, so the unit in /etc does not hide the package's.
func TestInstallFromThePackageRemovesAnEarlierArchiveInstall(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	m.Self = "/usr/bin/zoyya"
	sys.reset()
	res, oe := m.Install(context.Background(), false)
	if oe != nil {
		t.Fatal(oe)
	}
	if res.Layout != Packaged || !slices.Equal(res.Removed, []string{LocalUnit, LocalDaemon, LocalCommand, LocalPolicy}) || !res.Restarted {
		t.Fatalf("result %+v", res)
	}
	for _, p := range res.Removed {
		if there(root, p) {
			t.Errorf("%s is still there", p)
		}
	}
	if m.Layout() != Packaged {
		t.Fatalf("layout %q", m.Layout())
	}
}

// A unit in /etc that zoyya did not write is not zoyya's to remove.
func TestAUnitZoyyaDidNotWriteIsNeverRemoved(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	put(t, root, LocalUnit, "[Service]\nExecStart=/opt/mine\n", 0o644)
	m := Manager{Root: root, Sys: sys}
	res, oe := m.Install(context.Background(), false)
	if oe != nil || len(res.Removed) != 0 || !there(root, LocalUnit) {
		t.Fatalf("%+v, %v; the person's own unit must stay", res, oe)
	}
}

func TestInstallDryRunChangesNothing(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	res, oe := m.Install(context.Background(), true)
	if oe != nil {
		t.Fatal(oe)
	}
	if !res.DryRun || len(res.Wrote) != 4 || res.Running {
		t.Fatalf("result %+v", res)
	}
	if got := sys.changes(); len(got) != 0 {
		t.Fatalf("a dry run ran %q", got)
	}
	for _, p := range []string{LocalCommand, LocalDaemon, LocalUnit, LocalPolicy} {
		if there(root, p) {
			t.Errorf("a dry run wrote %s", p)
		}
	}
}

func TestAFailedStartSaysWhereToReadWhy(t *testing.T) {
	root := t.TempDir()
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	sys := &fakeSystem{fail: map[string]error{"systemctl start " + UnitName: errors.New("exit status 1")}}
	_, oe := Manager{Root: root, Sys: sys}.Install(context.Background(), false)
	wantCode(t, oe, out.ServiceDenied)
	if !strings.Contains(oe.Hint, "zoyya service read") {
		t.Fatalf("hint %q", oe.Hint)
	}
}

func TestStart(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys}
	_, oe := m.Start(context.Background(), false)
	wantCode(t, oe, out.ServiceMissing)

	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	if already, oe := m.Start(context.Background(), true); oe != nil || already || len(sys.changes()) != 0 {
		t.Fatalf("dry run: %v, %v, ran %q", already, oe, sys.changes())
	}
	if already, oe := m.Start(context.Background(), false); oe != nil || already || !sys.active {
		t.Fatalf("start: %v, %v", already, oe)
	}
	if already, oe := m.Start(context.Background(), false); oe != nil || !already {
		t.Fatalf("second start: %v, %v", already, oe)
	}
}

func withData(t *testing.T, root string) {
	t.Helper()
	put(t, root, "/etc/zoyya/rules.toml", "mode = \"silent-allow\"\n", 0o644)
	put(t, root, "/var/lib/zoyya/zoyya.db", "log", 0o600)
	put(t, root, "/run/zoyya/zoyyad.sock", "", 0o666)
	if err := os.MkdirAll(filepath.Join(root, PinFolder), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestUninstallAnArchiveInstallWithItsData(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	withData(t, root)
	put(t, root, "/usr/local/bin/other", "not zoyya's", 0o755)
	res, oe := m.Uninstall(context.Background(), false)
	if oe != nil {
		t.Fatal(oe)
	}
	for _, p := range append([]string{LocalUnit, LocalDaemon, LocalCommand, LocalPolicy, filepath.Dir(LocalDaemon), PinFolder}, DataFolders...) {
		if there(root, p) {
			t.Errorf("%s is still there", p)
		}
		if !slices.Contains(res.Removed, p) {
			t.Errorf("%s is not named as removed: %q", p, res.Removed)
		}
	}
	if !there(root, "/usr/local/bin/other") || !there(root, "/etc") || !there(root, "/var/lib") {
		t.Fatal("the uninstall removed what is not zoyya's")
	}
	if sys.active || !slices.Contains(sys.changes(), "systemctl disable --now "+UnitName) {
		t.Fatalf("zoyyad not stopped: ran %q", sys.changes())
	}
	if m.Layout() != None || res.Package != "" {
		t.Fatalf("layout %q, package %q", m.Layout(), res.Package)
	}
}

// --keep-data keeps the data, and still removes the pins: a pinned program
// must not outlive zoyya.
func TestUninstallKeepDataKeepsEveryDataFolder(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{active: true}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	withData(t, root)
	res, oe := Manager{Root: root, Sys: sys}.Uninstall(context.Background(), true)
	if oe != nil {
		t.Fatal(oe)
	}
	for _, p := range DataFolders {
		if !there(root, p) {
			t.Errorf("--keep-data removed %s", p)
		}
	}
	if there(root, PinFolder) {
		t.Error("--keep-data kept the pins, so the programs stay attached")
	}
	if !there(root, PackagedUnit) || !slices.Equal(res.Removed, []string{PinFolder}) || res.Package != "sudo apt remove zoyya" {
		t.Fatalf("result %+v", res)
	}
}

// Uninstall removes the queue's nft table once zoyyad has stopped, also
// with --keep-data, and says so; a table that is not there is not named.
func TestUninstallRemovesTheQueueTable(t *testing.T) {
	for _, there := range []bool{true, false} {
		root, sys := t.TempDir(), &fakeSystem{active: true}
		put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
		calls := 0
		m := Manager{Root: root, Sys: sys, RemoveTable: func() (bool, error) { calls++; return there, nil }}
		res, oe := m.Uninstall(context.Background(), true)
		if oe != nil {
			t.Fatal(oe)
		}
		named := slices.Contains(res.Removed, "nft table inet "+QueueTable)
		if calls != 1 || named != there {
			t.Fatalf("table there %v: %d call(s), result %+v", there, calls, res)
		}
	}
}

// A link in the place of a data folder is removed as a link: what it points
// to is never touched.
func TestUninstallNeverFollowsALinkInADataFolder(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	elsewhere := t.TempDir()
	put(t, elsewhere, "precious", "keep me", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "/var/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "/var/lib/zoyya")); err != nil {
		t.Fatal(err)
	}
	if _, oe := (Manager{Root: root, Sys: sys}).Uninstall(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	if !there(elsewhere, "precious") {
		t.Fatal("the uninstall followed a link and removed what it points to")
	}
	if there(root, "/var/lib/zoyya") {
		t.Fatal("the link is still there")
	}
}

func TestUninstallWhenNothingIsInstalled(t *testing.T) {
	sys := &fakeSystem{}
	_, oe := Manager{Root: t.TempDir(), Sys: sys}.Uninstall(context.Background(), false)
	wantCode(t, oe, out.ServiceMissing)
	if len(sys.changes()) != 0 {
		t.Fatalf("ran %q", sys.changes())
	}
}

// root copies an archive's files into the system only when no other
// account could have changed them.
func TestInstallRefusesFilesOtherAccountsCouldChange(t *testing.T) {
	for name, change := range map[string]func(dir string) error{
		"the daemon":   func(dir string) error { return os.Chmod(filepath.Join(dir, "zoyyad"), 0o777) },
		"the command":  func(dir string) error { return os.Chmod(filepath.Join(dir, "zoyya"), 0o775) },
		"their folder": func(dir string) error { return os.Chmod(dir, 0o777) },
		"a linked daemon": func(dir string) error {
			other := filepath.Join(t.TempDir(), "zoyyad")
			if err := os.WriteFile(other, []byte("elsewhere"), 0o755); err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(dir, "zoyyad")); err != nil {
				return err
			}
			return os.Symlink(other, filepath.Join(dir, "zoyyad"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, sys := t.TempDir(), &fakeSystem{}
			self := unpacked(t, "daemon v1")
			if err := change(filepath.Dir(self)); err != nil {
				t.Fatal(err)
			}
			_, oe := Manager{Root: root, Sys: sys, Self: self}.Install(context.Background(), false)
			wantCode(t, oe, out.ServiceDenied)
			if there(root, LocalDaemon) || len(sys.changes()) != 0 {
				t.Fatal("files another account could change were installed")
			}
		})
	}
}

// root copies an archive's files only when no account but root and the
// folder's owner could rename what is in any folder above them.
func TestInstallRefusesAnArchiveBelowAFolderOthersCanWrite(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil { // not sticky
		t.Fatal(err)
	}
	dir := filepath.Join(shared, "zoyya_1")
	put(t, dir, "zoyya", "the command line", 0o755)
	put(t, dir, "zoyyad", "daemon v1", 0o755)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	root, sys := t.TempDir(), &fakeSystem{}
	_, oe := Manager{Root: root, Sys: sys, Self: filepath.Join(dir, "zoyya")}.Install(context.Background(), false)
	wantCode(t, oe, out.ServiceDenied)
	if !strings.Contains(oe.Message, "above the archive's folder") || there(root, LocalDaemon) || len(sys.changes()) != 0 {
		t.Fatalf("%q; something was installed", oe.Message)
	}
	// The same folder made sticky, as /tmp is, passes.
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, oe := (Manager{Root: root, Sys: sys, Self: filepath.Join(dir, "zoyya")}).Install(context.Background(), false); oe != nil {
		t.Fatalf("below a sticky folder: %v", oe)
	}
}

// A file with the bytes of the install and another mode is written again.
func TestInstallRewritesAFileWhoseModeDiffers(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	if err := os.Chmod(filepath.Join(root, LocalDaemon), 0o775); err != nil {
		t.Fatal(err)
	}
	res, oe := m.Install(context.Background(), false)
	if oe != nil || !slices.Equal(res.Wrote, []string{LocalDaemon}) {
		t.Fatalf("%+v, %v", res, oe)
	}
	if fi, _ := os.Stat(filepath.Join(root, LocalDaemon)); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// Under a packaged install, a unit in /etc and a /usr/local/bin/zoyya that
// zoyya did not write are the person's: the uninstall leaves them.
func TestUninstallOfAPackageLeavesFilesZoyyaDidNotWrite(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{active: true}
	put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
	put(t, root, LocalUnit, "[Service]\nExecStart=/opt/mine\n", 0o644)
	put(t, root, LocalCommand, "someone else's zoyya", 0o755)
	m := Manager{Root: root, Sys: sys}
	if m.Layout() != Packaged {
		t.Fatalf("layout %q, want the package's", m.Layout())
	}
	res, oe := m.Uninstall(context.Background(), true)
	if oe != nil {
		t.Fatal(oe)
	}
	if !there(root, LocalUnit) || !there(root, LocalCommand) || len(res.Removed) != 0 {
		t.Fatalf("removed %q", res.Removed)
	}
}

// The folder of the daemon goes only when nothing else is in it.
func TestUninstallKeepsTheDaemonsFolderWithOtherFiles(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	m := Manager{Root: root, Sys: sys, Self: unpacked(t, "daemon v1")}
	if _, oe := m.Install(context.Background(), false); oe != nil {
		t.Fatal(oe)
	}
	other := filepath.Join(filepath.Dir(LocalDaemon), "notes")
	put(t, root, other, "not zoyya's", 0o644)
	res, oe := m.Uninstall(context.Background(), true)
	if oe != nil {
		t.Fatal(oe)
	}
	if !there(root, other) || slices.Contains(res.Removed, filepath.Dir(LocalDaemon)) || there(root, LocalDaemon) {
		t.Fatalf("removed %q", res.Removed)
	}
}

// The answer names the package manager that owns the unit.
func TestUninstallNamesThePackageManagerThatOwnsTheUnit(t *testing.T) {
	for name, c := range map[string]struct {
		fail map[string]error
		dnf  bool
		want string
	}{
		"dpkg":                {nil, false, "sudo apt remove zoyya"},
		"rpm with dnf":        {map[string]error{"dpkg-query --search " + PackagedUnit: errors.New("exit status 1")}, true, "sudo dnf remove zoyya"},
		"rpm without dnf":     {map[string]error{"dpkg-query --search " + PackagedUnit: errors.New("exit status 1")}, false, "sudo rpm --erase zoyya"},
		"neither knows of it": {map[string]error{"dpkg-query --search " + PackagedUnit: errors.New("x"), "rpm --query --file " + PackagedUnit: errors.New("x")}, true, "remove the zoyya package with the package manager of this system"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			put(t, root, PackagedUnit, Unit(PackagedDaemon), 0o644)
			if c.dnf {
				put(t, root, "/usr/bin/dnf", "", 0o755)
			}
			res, oe := Manager{Root: root, Sys: &fakeSystem{fail: c.fail}}.Uninstall(context.Background(), true)
			if oe != nil || res.Package != c.want {
				t.Fatalf("%q, %v; want %q", res.Package, oe, c.want)
			}
		})
	}
}

// root writes zoyya only into folders no other account could change, as
// the GitHub runner's /usr/local/bin (mode 0777) could be. The refusal names
// the folder and how to close it, also when zoyya runs from that folder.
func TestInstallRefusesATargetFolderOthersCanWrite(t *testing.T) {
	root, sys := t.TempDir(), &fakeSystem{}
	bin := filepath.Join(root, filepath.Dir(LocalCommand))
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, self := range []string{unpacked(t, "daemon v1"), filepath.Join(bin, "zoyya")} {
		_, oe := Manager{Root: root, Sys: sys, Self: self}.Install(context.Background(), false)
		wantCode(t, oe, out.ServiceDenied)
		if !strings.Contains(oe.Message, bin+", where the install puts Zoyya, can be written by every account") ||
			!strings.Contains(oe.Hint, "sudo chmod go-w "+shellQuote(bin)) || strings.Contains(oe.Hint, "unpack") {
			t.Fatalf("from %s: %q, hint %q", self, oe.Message, oe.Hint)
		}
		for _, p := range []string{LocalCommand, LocalDaemon, LocalUnit} {
			if there(root, p) {
				t.Fatalf("%s was written", p)
			}
		}
		if len(sys.changes()) != 0 {
			t.Fatalf("ran %q", sys.changes())
		}
	}
}
