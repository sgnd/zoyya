//go:build linux || darwin

package transport

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// sockDir is a fresh folder for one socket. The system's temp folder is used
// directly: a unix socket path has a short length limit.
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func me() uint32 { return uint32(os.Geteuid()) }

func listen(t *testing.T, path string) *Listener {
	t.Helper()
	ln, err := Listen(path, ListenConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func dial(path string, uid uint32) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Dial(ctx, path, DialConfig{ServerUID: uid})
}

func TestListenMakesASocketWithTheMode(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	listen(t, path)
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o666 {
		t.Fatalf("mode = %v; want a socket with 0666", fi.Mode())
	}
}

func TestPeerOfReadsTheKernelCredentials(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	ln := listen(t, path)
	got := make(chan Peer, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		p, err := PeerOf(c)
		if err != nil {
			errc <- err
			return
		}
		got <- p
	}()
	c, err := dial(path, me())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case p := <-got:
		if p.UID != me() || p.PID != int32(os.Getpid()) || p.GID != uint32(os.Getegid()) {
			t.Fatalf("peer = %+v; want uid %d, gid %d, pid %d", p, me(), os.Getegid(), os.Getpid())
		}
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("no connection accepted")
	}
}

// The client refuses a daemon that is not run by the account it expects: a
// process of another account bound the socket. Production expects root.
func TestDialRefusesAServerOfAnotherAccount(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	listen(t, path)
	c, err := dial(path, me()+1)
	if !errors.Is(err, ErrUntrusted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
}

func TestCheckServerRefusesAPeerOfAnotherAccount(t *testing.T) {
	if err := checkServer(501, 0); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v", err)
	}
	if err := checkServer(0, 0); err != nil {
		t.Fatalf("root server refused: %v", err)
	}
}

// A daemon that refuses a busy client writes its answer and closes at once,
// often before the client reads who the server is. Dial must still accept
// that server and hand the answer over, or the client gets a transport error
// instead of the answer. The connect step waits until the server has closed,
// so the order is fixed; the rest of Dial runs as it does in production.
func TestDialAcceptsAServerThatAnsweredAndClosedFirst(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	ln := listen(t, path)
	closed := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, err = c.Write([]byte("busy\n"))
			if cerr := c.Close(); err == nil {
				err = cerr
			}
		}
		closed <- err
	}()
	connectThenWait := func(ctx context.Context, path string) (net.Conn, error) {
		c, err := connect(ctx, path)
		if err != nil {
			return nil, err
		}
		if err := <-closed; err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialVia(ctx, path, DialConfig{ServerUID: me()}, connectThenWait)
	if err != nil {
		t.Fatalf("Dial refused a server that answered and closed: %v", err)
	}
	defer c.Close()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "busy\n" {
		t.Fatalf("answer = %q, %v; want %q", got, err, "busy\n")
	}
}

func TestDialTrustsRootByDefault(t *testing.T) {
	if (DialConfig{}).ServerUID != 0 {
		t.Fatal("the zero DialConfig must expect root")
	}
}

// A socket folder any account can write to lets another account put its own
// socket or a link there. Neither side uses one.
func TestAFolderWritableByOthersIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o777, 0o770, 0o702} {
		dir := sockDir(t)
		path := filepath.Join(dir, "d.sock")
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if ln, err := Listen(path, ListenConfig{}); !errors.Is(err, ErrUntrusted) {
			if ln != nil {
				_ = ln.Close()
			}
			t.Fatalf("mode %#o: Listen err = %v; want %v", mode, err, ErrUntrusted)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mode %#o: a socket was made anyway", mode)
		}
	}
}

func TestDialRefusesASocketInAFolderWritableByOthers(t *testing.T) {
	dir := sockDir(t)
	path := filepath.Join(dir, "d.sock")
	listen(t, path)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(path, me()); !errors.Is(err, ErrUntrusted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
}

func TestListenRefusesAModeThatIsNotPermissionBits(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	for _, m := range []os.FileMode{0o1666, 0o066, os.ModeSetuid | 0o666} {
		if ln, err := Listen(path, ListenConfig{Mode: m}); err == nil {
			_ = ln.Close()
			t.Fatalf("mode %v accepted", m)
		}
	}
	ln, err := Listen(path, ListenConfig{Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, _ := os.Lstat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v; want 0600", fi.Mode())
	}
}

// A link at the socket path could aim the daemon's chmod or a client's
// request somewhere else. Listen does not follow it or remove it; Dial does
// not connect through it.
func TestASymlinkAtTheSocketPathIsRefused(t *testing.T) {
	dir := sockDir(t)
	real := filepath.Join(dir, "real.sock")
	listen(t, real)
	link := filepath.Join(dir, "d.sock")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(link, ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("Listen err = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode().Type() != os.ModeSymlink {
		t.Fatalf("the link was changed: %v %v", fi, err)
	}
	if c, err := dial(link, me()); !errors.Is(err, ErrUntrusted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("Dial err = %v; want %v", err, ErrUntrusted)
	}
}

func TestASymlinkedFolderIsRefused(t *testing.T) {
	dir := sockDir(t)
	if err := os.Mkdir(filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "run")); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(filepath.Join(dir, "run", "d.sock"), ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
}

func TestListenLeavesAFileAtThePathAlone(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(path, ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatalf("the file was changed: %q %v", b, err)
	}
}

func TestListenRefusesWhileAnotherDaemonAnswers(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	listen(t, path)
	if ln, err := Listen(path, ListenConfig{}); err == nil {
		_ = ln.Close()
		t.Fatal("a second Listen took over a live socket")
	}
	if c, err := dial(path, me()); err != nil {
		t.Fatalf("the first socket stopped answering: %v", err)
	} else {
		_ = c.Close()
	}
}

func TestListenReplacesAStaleSocket(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	_ = old.Close()
	listen(t, path)
	c, err := dial(path, me())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// A socket that does not take a connection for another reason than "nobody
// listens" (here: no permission to connect) may belong to a live daemon.
// Listen keeps it.
func TestAStaleSocketIsRemovedOnlyWhenNobodyListens(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects to a socket of any mode")
	}
	path := filepath.Join(sockDir(t), "d.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	_ = old.Close()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(path, ListenConfig{}); err == nil {
		_ = ln.Close()
		t.Fatal("Listen replaced a socket it could not connect to")
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("the socket was removed: %v %v", fi, err)
	}
}

// A parent folder another account can write lets that account rename the
// socket folder away and put its own in place.
func TestAParentFolderWritableByOthersIsRefused(t *testing.T) {
	parent := filepath.Join(sockDir(t), "a")
	dir := filepath.Join(parent, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "d.sock")
	listen(t, path)
	if c, err := dial(path, me()); err != nil {
		t.Fatalf("a good layout was refused: %v", err)
	} else {
		_ = c.Close()
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(path, me()); !errors.Is(err, ErrUntrusted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("Dial err = %v; want %v", err, ErrUntrusted)
	}
	if ln, err := Listen(filepath.Join(dir, "e.sock"), ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("Listen err = %v; want %v", err, ErrUntrusted)
	}
}

// A link above the socket folder is followed: its target is checked too. A
// folder every account can write, reached only through a link, lets another
// account swap the socket folder away.
func TestALinkedParentWritableByOthersIsRefused(t *testing.T) {
	base := sockDir(t)
	open := filepath.Join(base, "open")
	if err := os.MkdirAll(filepath.Join(open, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "l")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	listen(t, filepath.Join(open, "run", "d.sock"))
	path := filepath.Join(link, "run", "d.sock")
	if c, err := dial(path, me()); err != nil {
		t.Fatalf("a good layout was refused: %v", err)
	} else {
		_ = c.Close()
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(path, me()); !errors.Is(err, ErrUntrusted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("Dial err = %v; want %v", err, ErrUntrusted)
	}
	if ln, err := Listen(filepath.Join(link, "run", "e.sock"), ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("Listen err = %v; want %v", err, ErrUntrusted)
	}
}

// zoyyad must start at its default path on a stock system: the folders above
// that path, read as they are on this host, pass the check that Listen and
// Dial run. The account is root, the one zoyyad runs as. Nothing is written.
func TestTheFoldersAboveTheDefaultPathAreTrusted(t *testing.T) {
	path := DefaultPath()
	if path == "" {
		t.Skip("zoyyad has no default path on this system")
	}
	if err := checkParents(filepath.Dir(path), 0); err != nil {
		t.Fatalf("the folders above %s: %v", path, err)
	}
}

// The rule for a folder above the socket, on made-up owners, groups and
// modes. The account the daemon runs as is 501 here; root is 0.
func TestTheRuleForAFolderAboveTheSocket(t *testing.T) {
	const (
		uid    = 501
		other  = 502
		staff  = 20 // a group of people, not of the system
		wheel  = 0
		daemon = 1 // macOS: the group of /private/var/run
	)
	dir := fs.ModeDir
	cases := []struct {
		name  string
		goos  string
		f     folderFacts
		trust bool
	}{
		{"root, 0755", "linux", folderFacts{dir | 0o755, 0, wheel}, true},
		{"the daemon's own account, 0700", "linux", folderFacts{dir | 0o700, uid, staff}, true},
		{"another account", "linux", folderFacts{dir | 0o755, other, wheel}, false},
		{"macOS /private/var/run: root, group daemon, 0775", "darwin", folderFacts{dir | 0o775, 0, daemon}, true},
		{"root, group wheel, 0775, macOS", "darwin", folderFacts{dir | 0o775, 0, wheel}, true},
		{"root, group root, 0775, Linux", "linux", folderFacts{dir | 0o775, 0, wheel}, true},
		{"group daemon is no system group on Linux", "linux", folderFacts{dir | 0o775, 0, daemon}, false},
		{"group-writable by another group", "darwin", folderFacts{dir | 0o775, 0, staff}, false},
		{"group-writable by another group, Linux", "linux", folderFacts{dir | 0o775, 0, staff}, false},
		{"group-writable by a system group, owner not root", "darwin", folderFacts{dir | 0o775, uid, daemon}, false},
		{"writable by others without the sticky bit", "darwin", folderFacts{dir | 0o777, 0, daemon}, false},
		{"writable by others only, without the sticky bit", "linux", folderFacts{dir | 0o757, 0, wheel}, false},
		{"writable by others with the sticky bit", "linux", folderFacts{dir | fs.ModeSticky | 0o777, 0, wheel}, true},
		{"group-writable by another group with the sticky bit", "linux", folderFacts{dir | fs.ModeSticky | 0o775, 0, staff}, true},
		{"a link owned by root", "darwin", folderFacts{fs.ModeSymlink | 0o755, 0, wheel}, true},
		{"a link of another account", "darwin", folderFacts{fs.ModeSymlink | 0o755, other, wheel}, false},
		{"a file", "linux", folderFacts{0o755, 0, wheel}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := trustParent("/x", c.f, uid, systemGroups(c.goos))
			if c.trust && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !c.trust && !errors.Is(err, ErrUntrusted) {
				t.Fatalf("err = %v; want %v", err, ErrUntrusted)
			}
		})
	}
}

// A service manager may start zoyyad with a strict umask. The socket still
// gets its mode, set as it is made, and the umask is back afterwards.
func TestListenSetsTheModeUnderAStrictUmask(t *testing.T) {
	path := filepath.Join(sockDir(t), "d.sock")
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	ln, err := Listen(path, ListenConfig{})
	after := syscall.Umask(0o077)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if after != 0o077 {
		t.Fatalf("umask after Listen = %#o; want %#o", after, 0o077)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o666 {
		t.Fatalf("mode = %v; want a socket with 0666", fi.Mode())
	}
}

// Between the bind and the check after it, a process that may write the
// folder could put a link in place of the new socket. Listen sets no mode by
// path, so the link's target keeps its mode, and the check refuses the link.
func TestASocketSwappedForALinkAfterTheBindIsRefused(t *testing.T) {
	dir := sockDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "d.sock")
	swap := func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Error(err)
		}
	}
	if ln, err := listenVia(path, ListenConfig{}, swap); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the link's target changed: %v %v; want mode 0600", fi, err)
	}
}

// A link at the socket path is never followed: the file it points at keeps
// its mode.
func TestListenLeavesTheTargetOfALinkAtTheSocketPathAlone(t *testing.T) {
	dir := sockDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "d.sock")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if ln, err := Listen(path, ListenConfig{}); !errors.Is(err, ErrUntrusted) {
		if ln != nil {
			_ = ln.Close()
		}
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the link's target changed: %v %v", fi, err)
	}
}

// MakeFolder makes the socket folder with mode 0755, also under a strict
// umask.
func TestMakeFolderMakesTheFolderWith0755(t *testing.T) {
	dir := filepath.Join(sockDir(t), "run")
	old := syscall.Umask(0o077)
	err := MakeFolder(dir)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("folder: %v %v; want a folder with 0755", fi, err)
	}
}

// A folder left from before with a stricter mode would keep every account
// but root from the socket. MakeFolder sets it to 0755.
func TestMakeFolderSetsAnExistingFolderTo0755(t *testing.T) {
	dir := filepath.Join(sockDir(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MakeFolder(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("folder: %v %v; want 0755", fi, err)
	}
}

// A link where the socket folder should be is refused and not followed: the
// folder it points at keeps its mode.
func TestMakeFolderDoesNotFollowALink(t *testing.T) {
	base := sockDir(t)
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "run")
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
	if err := MakeFolder(dir); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Lstat(target); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the link's target changed: %v %v", fi, err)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode().Type() != os.ModeSymlink {
		t.Fatalf("the link changed: %v %v", fi, err)
	}
}

// An existing folder that other accounts could write may hold what they put
// there; it is refused, not repaired.
func TestMakeFolderRefusesAFolderOthersCanWrite(t *testing.T) {
	dir := filepath.Join(sockDir(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := MakeFolder(dir); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode().Perm() != 0o777 {
		t.Fatalf("the folder changed: %v %v", fi, err)
	}
}

// A folder of another account is refused and left as it is. /usr belongs to
// root on Linux and macOS.
func TestMakeFolderRefusesAFolderOfAnotherAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns /usr")
	}
	before, err := os.Lstat("/usr")
	if err != nil {
		t.Skip("no /usr on this system")
	}
	if err := MakeFolder("/usr"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v; want %v", err, ErrUntrusted)
	}
	if after, err := os.Lstat("/usr"); err != nil || after.Mode() != before.Mode() {
		t.Fatalf("/usr changed: %v %v", after, err)
	}
}

// A sticky parent (such as /tmp) lets no other account rename what it does
// not own, so it is accepted.
func TestAStickyParentFolderIsAccepted(t *testing.T) {
	parent := filepath.Join(sockDir(t), "a")
	dir := filepath.Join(parent, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	listen(t, filepath.Join(dir, "d.sock"))
}
