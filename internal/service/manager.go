package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

// System runs the system's commands (systemctl, journalctl). Output returns
// what a command wrote to its standard output, also when it failed; Lines
// gives each line of its output to each as it comes, until the command ends
// or each returns an error.
type System interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
	Lines(ctx context.Context, each func([]byte) error, name string, args ...string) error
}

// Manager installs, starts and removes zoyyad's service.
type Manager struct {
	// Root is put in front of every path the manager reads or writes: ""
	// is the system's own root. A test gives a folder of its own.
	Root string
	// Sys runs systemctl and journalctl.
	Sys System
	// Self is the path of the running zoyya: an install from an archive
	// takes zoyyad from the same folder.
	Self string
}

// Layout says how zoyya was put on this computer.
type Layout string

const (
	// Packaged: a deb or rpm package installed the unit and the daemon.
	Packaged Layout = "package"
	// Archive: `service install` copied them from an unpacked archive.
	Archive Layout = "archive"
	// None: neither is there.
	None Layout = ""
)

func (m Manager) path(p string) string { return filepath.Join(m.Root, p) }

func (m Manager) exists(p string) bool {
	_, err := os.Lstat(m.path(p))
	return err == nil
}

// ours says the local unit is one `service install` wrote from an archive.
func (m Manager) ours() bool {
	b, err := os.ReadFile(m.path(LocalUnit))
	return err == nil && bytes.HasPrefix(b, []byte(archiveMark+"\n"))
}

// Layout returns how zoyya is installed now.
func (m Manager) Layout() Layout {
	switch {
	case m.ours():
		return Archive
	case m.exists(PackagedUnit):
		return Packaged
	}
	return None
}

// Active reports whether zoyyad runs now, as systemd says.
func (m Manager) Active(ctx context.Context) bool {
	o, _ := m.Sys.Output(ctx, "systemctl", "is-active", UnitName)
	return strings.TrimSpace(string(o)) == "active"
}

// InstallResult is what `service install` did, or would do on a dry run.
type InstallResult struct {
	Layout Layout `json:"layout"`
	// Wrote are the files written; Removed those an install from the
	// package took away from an earlier install from an archive.
	Wrote   []string `json:"wrote"`
	Removed []string `json:"removed"`
	// Running is true when zoyyad runs at the end; Restarted when the
	// install restarted it to run new files.
	Running   bool `json:"running"`
	Restarted bool `json:"restarted"`
	DryRun    bool `json:"dry_run,omitempty"`
}

func notFound() *out.Error {
	return out.Errf(out.ServiceMissing,
		"install the zoyya package, or run `sudo ./zoyya service install` in the folder of the unpacked archive",
		"zoyyad was not found: no package installed it, and it is not beside this zoyya")
}

// Install installs zoyyad's service, enables it at boot and starts it. From a
// package it only enables and starts the unit the package put there, and an
// earlier install from an archive is taken away (its files only; the data
// stays). From an archive it copies zoyya and zoyyad to the local folders and
// writes the unit, then does the same. A second run changes nothing that is
// in place; a run with new files restarts zoyyad on them. dryRun says what
// would happen and changes nothing.
func (m Manager) Install(ctx context.Context, dryRun bool) (InstallResult, *out.Error) {
	res := InstallResult{Wrote: []string{}, Removed: []string{}, DryRun: dryRun}
	var writes []fileWrite
	switch {
	case m.exists(PackagedUnit):
		res.Layout = Packaged
		if m.ours() {
			res.Removed = m.archiveFiles()
		}
	default:
		res.Layout = Archive
		daemon := filepath.Join(filepath.Dir(m.Self), "zoyyad")
		switch {
		case m.Self != "" && regularFile(daemon):
			// root copies these into the system: no other account may have
			// been able to change them.
			for _, p := range []string{m.Self, daemon, filepath.Dir(daemon)} {
				if err := closed(p); err != nil {
					return InstallResult{}, out.Errf(out.ServiceDenied,
						"unpack the archive again into a folder only you can write, then run `sudo ./zoyya service install` there",
						"%v; nothing was installed", err)
				}
			}
			writes = []fileWrite{
				{from: m.Self, to: LocalCommand, mode: 0o755},
				{from: daemon, to: LocalDaemon, mode: 0o755},
				{text: archiveUnit(), to: LocalUnit, mode: 0o644},
			}
		case m.ours():
			// zoyya runs from where an earlier install put it: there is
			// nothing new to copy, so the install enables and starts what
			// is there.
		default:
			return InstallResult{}, notFound()
		}
	}
	var changed bool
	for _, w := range writes {
		same, err := m.same(w)
		if err != nil {
			return InstallResult{}, installFailed(err)
		}
		if !same {
			res.Wrote = append(res.Wrote, w.to)
		}
	}
	active := m.Active(ctx)
	if dryRun {
		res.Running = active
		res.Restarted = active && (len(res.Wrote) > 0 || len(res.Removed) > 0)
		return res, nil
	}
	for _, w := range writes {
		if !contains(res.Wrote, w.to) {
			continue
		}
		if err := m.write(w); err != nil {
			return InstallResult{}, installFailed(err)
		}
		changed = true
	}
	for _, p := range res.Removed {
		if err := os.Remove(m.path(p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return InstallResult{}, installFailed(err)
		}
		changed = true
	}
	if len(res.Removed) > 0 {
		_ = os.Remove(m.path(filepath.Dir(LocalDaemon))) // only when empty
	}
	if changed {
		if err := m.systemctl(ctx, "daemon-reload"); err != nil {
			return InstallResult{}, err
		}
	}
	if err := m.systemctl(ctx, "enable", UnitName); err != nil {
		return InstallResult{}, err
	}
	verb := "start"
	if active && changed {
		verb, res.Restarted = "restart", true
	}
	// Type=notify: systemctl returns once zoyyad said it is ready, or failed.
	if err := m.systemctl(ctx, verb, UnitName); err != nil {
		return InstallResult{}, err
	}
	res.Running = m.Active(ctx)
	return res, nil
}

// archiveFiles are the files an install from an archive wrote, as far as
// they are there.
func (m Manager) archiveFiles() []string {
	var fs []string
	for _, p := range []string{LocalUnit, LocalDaemon, LocalCommand} {
		if m.exists(p) {
			fs = append(fs, p)
		}
	}
	return fs
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func installFailed(err error) *out.Error {
	return out.Errf(out.ServiceDenied, "put right the cause named here, then run `sudo zoyya service install` again",
		"the service was not installed: %v", err)
}

// systemctl runs one systemctl command. A failure names the command, and the
// hint the log that says why.
func (m Manager) systemctl(ctx context.Context, args ...string) *out.Error {
	if _, err := m.Sys.Output(ctx, "systemctl", args...); err != nil {
		return out.Errf(out.ServiceDenied, "read why with `zoyya service read`, and `zoyya doctor`",
			"systemctl %s failed: %v", strings.Join(args, " "), err)
	}
	return nil
}

// fileWrite is one file an install from an archive puts in place: the bytes
// of the file from, or text.
type fileWrite struct {
	from, text string
	to         string
	mode       fs.FileMode
}

func (w fileWrite) bytes() ([]byte, error) {
	if w.from == "" {
		return []byte(w.text), nil
	}
	return os.ReadFile(w.from)
}

// closed says p, not a link, cannot be written by group or others.
func closed(p string) error {
	fi, err := os.Lstat(p)
	switch {
	case err != nil:
		return err
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a link", p)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s can be changed by other accounts (mode %04o)", p, fi.Mode().Perm())
	}
	return nil
}

func regularFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// same says the file in place has the bytes and the mode the install would
// write.
func (m Manager) same(w fileWrite) (bool, error) {
	want, err := w.bytes()
	if err != nil {
		return false, err
	}
	fi, err := os.Lstat(m.path(w.to))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != w.mode {
		return false, err
	}
	have, err := os.ReadFile(m.path(w.to))
	return err == nil && bytes.Equal(have, want), err
}

// write puts one file in place: a new file beside it, written and synced,
// then renamed over the old one. A running zoyyad keeps the file it runs, and
// a crash leaves the old file or the new one, never half of one.
func (m Manager) write(w fileWrite) error {
	b, err := w.bytes()
	if err != nil {
		return err
	}
	dst := m.path(w.to)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".new-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	if err := f.Chmod(w.mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// Start starts zoyyad. It is not installed: SERVICE_MISSING.
func (m Manager) Start(ctx context.Context, dryRun bool) (already bool, oe *out.Error) {
	if m.Layout() == None {
		return false, notInstalled()
	}
	if m.Active(ctx) {
		return true, nil
	}
	if dryRun {
		return false, nil
	}
	return false, m.systemctl(ctx, "start", UnitName)
}

func notInstalled() *out.Error {
	return out.Errf(out.ServiceMissing, "run `sudo zoyya service install`", "the zoyya service is not installed")
}

// WaitStopped waits until systemd says zoyyad is no longer active, or
// timeout passes.
func (m Manager) WaitStopped(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !m.Active(ctx) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		t := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// UninstallResult is what `service uninstall` did.
type UninstallResult struct {
	Layout Layout `json:"layout"`
	// Removed are the files and folders taken away.
	Removed []string `json:"removed"`
	// Package is the command that removes the package, which holds the
	// unit and the daemon of a packaged install.
	Package string `json:"package,omitempty"`
}

// Uninstall stops zoyyad and takes it off the boot, removes the files an
// install from an archive wrote and, unless keepData, zoyyad's data folders.
// It runs only after zoyyad recorded the uninstall and a person confirmed
// it. The files of a package stay: the package manager removes them, and
// Package names its command.
func (m Manager) Uninstall(ctx context.Context, keepData bool) (UninstallResult, *out.Error) {
	res := UninstallResult{Layout: m.Layout(), Removed: []string{}}
	if res.Layout == None {
		return res, notInstalled()
	}
	if err := m.systemctl(ctx, "disable", "--now", UnitName); err != nil {
		return res, err
	}
	var errs []error
	if res.Layout == Archive {
		for _, p := range m.archiveFiles() {
			if err := os.Remove(m.path(p)); err != nil {
				errs = append(errs, err)
				continue
			}
			res.Removed = append(res.Removed, p)
		}
		// The folder of the daemon, when nothing else is in it.
		if os.Remove(m.path(filepath.Dir(LocalDaemon))) == nil {
			res.Removed = append(res.Removed, filepath.Dir(LocalDaemon))
		}
	}
	if err := m.systemctl(ctx, "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	if !keepData {
		for _, p := range DataFolders {
			removed, err := m.removeData(p)
			if err != nil {
				errs = append(errs, err)
			}
			if removed {
				res.Removed = append(res.Removed, p)
			}
		}
	}
	if res.Layout == Packaged {
		res.Package = m.packageCommand()
	}
	if len(errs) > 0 {
		return res, out.Errf(out.ServiceDenied, "remove what is left by hand; `zoyya doctor` shows what is there",
			"the service was uninstalled, and some of it could not be removed: %v", errors.Join(errs...))
	}
	return res, nil
}

// removeData removes one of the data folders. A link in its place is
// removed as a link: nothing it points to is touched.
func (m Manager) removeData(p string) (bool, error) {
	full := m.path(p)
	if _, err := os.Lstat(full); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err := os.RemoveAll(full); err != nil {
		return false, err
	}
	return true, nil
}

// packageCommand is the command that removes the zoyya package on this
// system.
func (m Manager) packageCommand() string {
	switch {
	case m.exists("/usr/bin/dpkg"):
		return "sudo apt remove zoyya"
	case m.exists("/usr/bin/dnf"):
		return "sudo dnf remove zoyya"
	case m.exists("/usr/bin/rpm"):
		return "sudo rpm -e zoyya"
	}
	return "remove the zoyya package with the package manager of this system"
}

// Describe says, for a person, what a layout is.
func Describe(l Layout) string {
	switch l {
	case Packaged:
		return "from the package"
	case Archive:
		return "from an archive, in " + filepath.Dir(LocalCommand) + " and " + filepath.Dir(LocalDaemon)
	}
	return "not installed"
}
