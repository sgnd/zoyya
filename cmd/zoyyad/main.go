// Command zoyyad is the zoyya daemon: the one process that decides, enforces
// and records. This first slice serves the local socket and answers
// `status`; it runs as root, under the system's service manager.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, transport.DefaultPath()); err != nil {
		fmt.Fprintln(os.Stderr, "zoyyad:", err)
		os.Exit(1)
	}
}

// run listens on path and serves until ctx ends.
func run(ctx context.Context, path string) error {
	ln, srv, err := listen(path)
	if err != nil {
		return err
	}
	return srv.Serve(ctx, ln)
}

// listen makes the socket folder when it is missing, then the socket and the
// server. A folder that is there already is checked, never changed.
func listen(path string) (*transport.Listener, *daemon.Server, error) {
	if path == "" {
		return nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, nil, fmt.Errorf("making the socket folder: %w", err)
	}
	ln, err := transport.Listen(path, transport.ListenConfig{})
	if err != nil {
		return nil, nil, err
	}
	// No look at the callers' process tree is wired yet, so every caller is
	// unknown, which is never a person (Config.Ancestors).
	srv, err := daemon.New(daemon.Config{Version: version})
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	return ln, srv, nil
}
