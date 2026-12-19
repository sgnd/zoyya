//go:build !linux && !darwin

package transport

import (
	"context"
	"net"

	"github.com/sgnd/zoyya/internal/out"
)

// On Windows the daemon will listen on the named pipe \\.\pipe\zoyya and
// read the client's token. Until that is built, every call says the platform
// is not supported, so nothing listens with weaker checks.

func unsupported() error {
	return out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
		"the zoyyad socket is not built for this system yet")
}

// Listener is the daemon's socket.
type Listener struct{}

// Listen returns PLATFORM_UNSUPPORTED.
func Listen(string, ListenConfig) (*Listener, error) { return nil, unsupported() }

// MakeFolder returns PLATFORM_UNSUPPORTED.
func MakeFolder(string) error { return unsupported() }

// Accept returns PLATFORM_UNSUPPORTED.
func (*Listener) Accept() (net.Conn, error) { return nil, unsupported() }

// Close does nothing.
func (*Listener) Close() error { return nil }

// Addr is nil.
func (*Listener) Addr() net.Addr { return nil }

// Dial returns PLATFORM_UNSUPPORTED.
func Dial(context.Context, string, DialConfig) (net.Conn, error) { return nil, unsupported() }

// PeerOf returns PLATFORM_UNSUPPORTED.
func PeerOf(net.Conn) (Peer, error) { return Peer{}, unsupported() }
