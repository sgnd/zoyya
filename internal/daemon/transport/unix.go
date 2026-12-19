//go:build linux || darwin

package transport

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Listener is the daemon's socket.
type Listener struct {
	ln   *net.UnixListener
	path string
}

// Listen makes the daemon's socket at path and listens on it.
//
// The folder must already exist as a real folder (not a link), owned by the
// account the daemon runs as, and writable by no other account: then no one
// else can put a socket, a link or a file in its place. An entry already at
// path is removed only when it is a socket nobody answers on; a link, a file
// or a live socket stops Listen and is left as it is.
//
// The socket gets its mode as it is made, never by a change of mode by path
// afterwards, which would follow a link put in its place. The process umask
// is changed around the bind for that, so Listen runs at start, before other
// work of the process makes files.
func Listen(path string, cfg ListenConfig) (*Listener, error) {
	return listenVia(path, cfg, nil)
}

// listenVia is Listen; bound, when not nil, runs right after the bind, where
// a test stands in for another process that changes the folder.
func listenVia(path string, cfg ListenConfig, bound func()) (*Listener, error) {
	mode, err := cfg.mode()
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	if err := checkFolder(filepath.Dir(path), uid); err != nil {
		return nil, err
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	ln, err := bindWithMode(path, mode)
	if err != nil {
		return nil, err
	}
	if bound != nil {
		bound()
	}
	if err := checkSocket(path, uid, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &Listener{ln: ln, path: path}, nil
}

// umaskMu keeps two binds of this package from changing the umask at once.
var umaskMu sync.Mutex

// bindWithMode binds a unix socket at path whose file has exactly mode. The
// kernel gives a new socket file 0777 less the umask, on Linux and macOS.
func bindWithMode(path string, mode fs.FileMode) (*net.UnixListener, error) {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := syscall.Umask(int(0o777 &^ mode))
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	return ln, nil
}

// folderMode is the mode of the socket folder: every account may reach the
// socket, only its owner may change what is in the folder.
const folderMode fs.FileMode = 0o755

// MakeFolder makes the socket folder dir with mode 0755, or sets a folder
// already there to 0755. The folder must belong to the account the process
// runs as and must not be writable by any other account; a link, a file, a
// folder of another account or one others can write is refused with
// ErrUntrusted and left as it is. The mode is set through an open descriptor
// of the folder, never by path, so a link swapped in cannot redirect it.
// The folders above dir are checked by Listen.
func MakeFolder(dir string) error {
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return fmt.Errorf("the folder above %s: %w", dir, err)
	}
	defer parent.Close()
	name := filepath.Base(dir)
	if err := parent.Mkdir(name, folderMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("making %s: %w", dir, err)
	}
	// Lstat first: os.Root follows a link that stays inside the parent.
	fi, err := parent.Lstat(name)
	if err != nil {
		return fmt.Errorf("the socket folder %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the socket folder %s is not a folder (a link or a file): %w", dir, ErrUntrusted)
	}
	f, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("opening the socket folder %s: %w", dir, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return fmt.Errorf("the socket folder %s: %w", dir, err)
	}
	if !os.SameFile(fi, opened) {
		return fmt.Errorf("the socket folder %s changed while it was opened: %w", dir, ErrUntrusted)
	}
	uid := uint32(os.Geteuid())
	if owner, ok := ownerOf(opened); !ok || owner != uid {
		return fmt.Errorf("the socket folder %s is owned by account %d, not %d: %w", dir, owner, uid, ErrUntrusted)
	}
	if perm := opened.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("the socket folder %s is writable by other accounts (mode %#o); zoyyad does not repair it: %w", dir, perm, ErrUntrusted)
	}
	if err := f.Chmod(folderMode); err != nil {
		return fmt.Errorf("setting the mode of %s: %w", dir, err)
	}
	after, err := f.Stat()
	if err != nil {
		return fmt.Errorf("the socket folder %s: %w", dir, err)
	}
	if after.Mode().Perm() != folderMode {
		return fmt.Errorf("the socket folder %s has mode %#o after it was set, not %#o", dir, after.Mode().Perm(), folderMode)
	}
	return nil
}

// Accept waits for the next connection.
func (l *Listener) Accept() (net.Conn, error) { return l.ln.Accept() }

// Close stops listening and removes the socket.
func (l *Listener) Close() error { return l.ln.Close() }

// Addr is the socket's address.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

// Dial connects to the daemon's socket at path. Before it connects, the
// socket and its folder must belong to cfg.ServerUID, the folder must be
// writable by no other account, and the path must be a socket, not a link.
// After it connects, the server process must run as cfg.ServerUID.
func Dial(ctx context.Context, path string, cfg DialConfig) (net.Conn, error) {
	return dialVia(ctx, path, cfg, connect)
}

// connect opens a connection to the socket at path.
func connect(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// dialVia is Dial with its connect step given, so a test can fix the order
// of the server's close and the client's checks.
func dialVia(ctx context.Context, path string, cfg DialConfig, connect func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	if err := checkFolder(filepath.Dir(path), cfg.ServerUID); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("the socket %s: %w", path, err)
	}
	if err := isOwnedSocket(path, fi, cfg.ServerUID); err != nil {
		return nil, err
	}
	c, err := connect(ctx, path)
	if err != nil {
		return nil, err
	}
	uid, err := serverAccount(c)
	if err == nil {
		err = checkServer(uid, cfg.ServerUID)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// serverAccount reads only the account of the process at the other end of c,
// which is all the client checks. On macOS the kernel keeps the peer's
// account once the peer has closed, but not its process ID, and a daemon
// that refuses a busy client closes at once.
func serverAccount(c net.Conn) (uint32, error) {
	return fromKernel(c, uidOfFD)
}

// PeerOf reads the identity of the process at the other end of c from the
// kernel.
func PeerOf(c net.Conn) (Peer, error) {
	return fromKernel(c, peerOfFD)
}

// fromKernel runs read on the socket of c.
func fromKernel[T any](c net.Conn, read func(fd int) (T, error)) (T, error) {
	var v T
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return v, fmt.Errorf("a %T is not a unix socket: %w", c, ErrUntrusted)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return v, err
	}
	var rerr error
	if err := raw.Control(func(fd uintptr) { v, rerr = read(int(fd)) }); err != nil {
		return v, err
	}
	if rerr != nil {
		return v, fmt.Errorf("reading the peer's identity: %w", rerr)
	}
	return v, nil
}

// checkFolder: dir is a real folder owned by uid and writable by no other
// account, and so is every folder above it (checkParents).
func checkFolder(dir string, uid uint32) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("the socket folder: %w", err)
	}
	if err := checkParents(dir, uid); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("the socket folder: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the socket folder %s is not a folder (a link or a file): %w", dir, ErrUntrusted)
	}
	if owner, ok := ownerOf(fi); !ok || owner != uid {
		return fmt.Errorf("the socket folder %s is owned by account %d, not %d: %w", dir, owner, uid, ErrUntrusted)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("the socket folder %s is writable by other accounts (mode %#o): %w", dir, fi.Mode().Perm(), ErrUntrusted)
	}
	return nil
}

// checkParents walks every folder above dir up to the root, both as written
// and with links resolved (on macOS /var is a link to /private/var). Each
// must belong to root or uid, and no other account may rename what is in it:
// not writable by others, and not writable by its group, unless the sticky
// bit is set, as on /tmp. One exception for the group: a folder of root may
// be writable by a system group (systemGroups), as macOS ships
// /private/var/run, root:daemon 0775. A link on the way may belong to root or
// uid; its target is in the resolved walk.
func checkParents(dir string, uid uint32) error {
	parent := filepath.Dir(dir)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("the folders above %s: %w", dir, err)
	}
	for _, start := range []string{parent, resolved} {
		for p := start; ; p = filepath.Dir(p) {
			if err := checkParent(p, uid); err != nil {
				return err
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return nil
}

func checkParent(p string, uid uint32) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("a folder above the socket: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s, above the socket, has no owner the system reports: %w", p, ErrUntrusted)
	}
	return trustParent(p, folderFacts{mode: fi.Mode(), owner: st.Uid, group: st.Gid}, uid, systemGroups(runtime.GOOS))
}

// folderFacts is what the check of a folder above the socket reads.
type folderFacts struct {
	mode         fs.FileMode
	owner, group uint32
}

// systemGroups are the groups of the system, per GOOS, that may write a
// folder above the socket. On a stock system root is their only member; on
// macOS the account daemon has the group daemon as its primary group.
func systemGroups(goos string) []uint32 {
	if goos == "darwin" {
		return []uint32{0, 1} // wheel, daemon
	}
	return []uint32{0} // root
}

// trustParent decides on one folder above the socket, p, that has facts f.
// uid is the account the socket must belong to; groups are systemGroups.
func trustParent(p string, f folderFacts, uid uint32, groups []uint32) error {
	if f.owner != 0 && f.owner != uid {
		return fmt.Errorf("%s, above the socket, is owned by account %d: %w", p, f.owner, ErrUntrusted)
	}
	perm := f.mode.Perm()
	switch {
	case f.mode.Type() == fs.ModeSymlink:
		return nil
	case !f.mode.IsDir():
		return fmt.Errorf("%s, above the socket, is not a folder: %w", p, ErrUntrusted)
	case f.mode&fs.ModeSticky != 0:
		return nil
	case perm&0o002 != 0:
		return fmt.Errorf("%s, above the socket, is writable by every account (mode %#o): %w", p, perm, ErrUntrusted)
	case perm&0o020 != 0 && (f.owner != 0 || !slices.Contains(groups, f.group)):
		return fmt.Errorf("%s, above the socket, is writable by group %d (mode %#o), which is not a system group of a folder of root: %w",
			p, f.group, perm, ErrUntrusted)
	}
	return nil
}

// checkSocket: path is a socket owned by uid with exactly mode.
func checkSocket(path string, uid uint32, mode os.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("the socket %s: %w", path, err)
	}
	if err := isOwnedSocket(path, fi, uid); err != nil {
		return err
	}
	if fi.Mode().Perm() != mode {
		return fmt.Errorf("the socket %s has mode %#o, not %#o: %w", path, fi.Mode().Perm(), mode, ErrUntrusted)
	}
	return nil
}

func isOwnedSocket(path string, fi fs.FileInfo, uid uint32) error {
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s is not a socket (a link or a file): %w", path, ErrUntrusted)
	}
	if owner, ok := ownerOf(fi); !ok || owner != uid {
		return fmt.Errorf("the socket %s is owned by account %d, not %d: %w", path, owner, uid, ErrUntrusted)
	}
	return nil
}

func ownerOf(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// removeStale removes a socket left at path by a daemon that is gone. Anything
// else at path stops the start, and is left as it is.
func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket (a link or a file); zoyyad does not remove it: %w", path, ErrUntrusted)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("another process answers at %s; is zoyyad already running?", path)
	}
	// Only "connection refused" says nobody listens. A full backlog or a
	// timeout may be a live daemon that is busy: its socket stays.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("the socket %s did not take a connection, and may belong to a live zoyyad, so it stays: %w", path, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("removing the old socket %s: %w", path, err)
	}
	return nil
}
