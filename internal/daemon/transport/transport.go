// Package transport is the local socket between zoyya and zoyyad, and the
// identity of the process at the other end as the kernel reports it.
//
// The daemon listens only on a local socket, never on a network port. Each
// side checks the other: the daemon reads the caller's account and process
// from the kernel at accept, and the client refuses a socket, a folder or a
// server process that does not belong to the account zoyyad runs as.
//
// The folders are checked so that no other account can put its own socket in
// place. The folder of the socket belongs to the account zoyyad runs as and is
// writable by no one else. Every folder above it, as written and with links
// resolved, belongs to root or that account, is not writable by others
// unless it is sticky (as /tmp is), and is not writable by its group unless
// it is sticky or it belongs to root and its group is a system group: wheel
// (0) or daemon (1) on macOS, root (0) on Linux. On a stock system root is
// the only member of those groups, and on macOS the account daemon has the
// group daemon as its primary group; macOS ships /private/var/run as
// root:daemon 0775.
//
// Linux and macOS use a unix socket (unix.go). Other systems, Windows among
// them, get PLATFORM_UNSUPPORTED until their transport is built
// (unsupported.go).
package transport

import (
	"errors"
	"fmt"
	"os"
	"runtime"
)

// Peer is the process at the other end of a connection, as the kernel
// reports it. Nothing in it comes from a message.
type Peer struct {
	UID uint32
	GID uint32 // the primary group
	PID int32  // 0 when the kernel gives none
}

// ErrUntrusted marks a socket, a folder or a peer that does not belong to the
// account it must belong to. Nothing is opened, removed or sent past it.
var ErrUntrusted = errors.New("not trusted")

// ListenConfig sets how the daemon's socket is made.
type ListenConfig struct {
	// Mode is the socket's file mode. Zero means 0666: any local account may
	// connect, and the daemon decides per request. A mode outside 0777, or one
	// without read and write for the owner, is refused.
	Mode os.FileMode
}

// DialConfig sets what the client checks before and after it connects.
type DialConfig struct {
	// ServerUID is the account the socket, its folder and the server process
	// must belong to. The zero value is root, the account zoyyad runs as.
	ServerUID uint32
}

const defaultMode os.FileMode = 0o666

func (c ListenConfig) mode() (os.FileMode, error) {
	m := c.Mode
	if m == 0 {
		return defaultMode, nil
	}
	if m&^0o777 != 0 || m&0o600 != 0o600 {
		return 0, fmt.Errorf("socket mode %#o: want permission bits only, with read and write for the owner", m)
	}
	return m, nil
}

// DefaultPath is where zoyyad listens on this system, or "" where it does
// not listen yet.
func DefaultPath() string {
	switch runtime.GOOS {
	case "linux":
		return "/run/zoyya/zoyyad.sock"
	case "darwin":
		return "/var/run/zoyya/zoyyad.sock"
	}
	return ""
}

// checkServer refuses a server process that does not run as the account the
// client expects: something else bound the socket.
func checkServer(uid, want uint32) error {
	if uid != want {
		return fmt.Errorf("the process at the socket runs as account %d, not %d: it is not zoyyad: %w", uid, want, ErrUntrusted)
	}
	return nil
}
