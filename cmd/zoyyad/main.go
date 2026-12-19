// Command zoyyad is the zoyya daemon: the one process that decides, enforces
// and records. This first slice serves the local socket and answers
// `status`; it runs as root, under the system's service manager.
package main

import (
	"context"
	"errors"
	"fmt"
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
		os.Exit(exitCode(err))
	}
}

// exitCode is the exit code of err: the one the catalog gives its code, or 1
// for an error without a code. An error never exits 0.
func exitCode(err error) int {
	var oe *out.Error
	if errors.As(err, &oe) && oe.Exit != out.ExitOK {
		return oe.Exit
	}
	return out.ExitError
}

// run listens on path and serves until ctx ends.
func run(ctx context.Context, path string) error {
	ln, srv, err := listen(path)
	if err != nil {
		return err
	}
	return srv.Serve(ctx, ln)
}

// listen makes the socket folder, or sets the one there to its mode, then
// the socket and the server.
func listen(path string) (*transport.Listener, *daemon.Server, error) {
	if path == "" {
		return nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	if err := transport.MakeFolder(filepath.Dir(path)); err != nil {
		return nil, nil, fmt.Errorf("the socket folder: %w", err)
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
