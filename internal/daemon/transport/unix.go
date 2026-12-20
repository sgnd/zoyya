//go:build linux || darwin

package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/sgnd/zoyya/internal/trust"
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

// MakeFolder makes the socket folder dir with mode 0755, or takes a folder
// already there that has mode 0755. The folder must belong to the account
// the process runs as. A link, a file, a folder of another account and a
// folder already there with any other mode are refused with ErrUntrusted
// and left as they are: a folder found at the name may be another one moved
// there, so only a folder this call made gets its mode set, and a folder
// that counts as made but holds entries is refused. The mode is set
// through an open descriptor of the folder, never by path, so a link swapped
// in cannot redirect it. The folders above dir are checked by Listen.
func MakeFolder(dir string) error {
	return makeFolderVia(dir, nil)
}

// The steps of makeFolderVia where a test swaps the folder.
const (
	stepMade   = "made"   // after the Mkdir, before the look
	stepLooked = "looked" // after the look, before the open
)

// makeFolderVia is MakeFolder; step, when not nil, runs at each step above,
// where a test stands in for another process that swaps the folder.
func makeFolderVia(dir string, step func(string)) error {
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return fmt.Errorf("the folder above %s: %w", dir, err)
	}
	defer parent.Close()
	name := filepath.Base(dir)
	err = parent.Mkdir(name, folderMode)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("making %s: %w", dir, err)
	}
	made := err == nil
	if step != nil {
		step(stepMade)
	}
	// Lstat first: os.Root follows a link that stays inside the parent.
	fi, err := parent.Lstat(name)
	if err != nil {
		return fmt.Errorf("the socket folder %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the socket folder %s is not a folder (a link or a file): %w", dir, ErrUntrusted)
	}
	if step != nil {
		step(stepLooked)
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
	if !made {
		// Another folder of the same owner may have been moved to this
		// name; widening it would show its entries to every account.
		if perm := opened.Mode().Perm(); perm != folderMode {
			return fmt.Errorf("the socket folder %s was already there with mode %#o, not %#o; zoyyad changes the mode only of a folder it made (if it is the socket folder, run `chmod 755 %s`): %w",
				dir, perm, folderMode, dir, ErrUntrusted)
		}
		return nil
	}
	// A folder this call made is empty. One with entries was moved to the
	// name between the Mkdir and the look.
	if entries, err := f.ReadDir(1); len(entries) > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return fmt.Errorf("the socket folder %s holds entries, so this call did not make it: %w", dir, ErrUntrusted)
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
// and with links resolved (on macOS /var is a link to /private/var), and
// holds each to the rule of internal/trust with uid as the account besides
// root: no account but root and uid may rename what is in it. That rule lets
// a folder of root be writable by a system group, as macOS ships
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
	f := trust.Folder{Mode: fi.Mode(), Owner: st.Uid, Group: st.Gid}
	if why := trust.Above(f, uid, trust.SystemGroups(runtime.GOOS)); why != "" {
		return fmt.Errorf("%s, above the socket, %s: %w", p, why, ErrUntrusted)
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
