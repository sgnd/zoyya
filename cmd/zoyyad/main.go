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
		os.Exit(exitCode(err))
	}
}

// exitCode is the exit code of err: the one the catalog gives its code, or 1
// for an error without a code.
func exitCode(err error) int {
	var oe *out.Error
	if errors.As(err, &oe) {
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

// listen makes the socket folder when it is missing, then the socket and the
// server. A folder that is there already is checked, never changed.
func listen(path string) (*transport.Listener, *daemon.Server, error) {
	if path == "" {
		return nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	if err := makeFolder(filepath.Dir(path)); err != nil {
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

// folderMode is the mode of the socket folder: every account may reach the
// socket, only root may change what is in the folder.
const folderMode fs.FileMode = 0o755

// makeFolder makes the socket folder dir with folderMode when it is missing.
// Mkdir takes the process umask, so the mode is set again after it. The work
// runs inside the parent folder (os.Root), so a link put in place of the new
// folder cannot aim the chmod outside it. A folder that is there already is
// left as it is; Listen checks it.
func makeFolder(dir string) error {
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(dir)
	if err := parent.Mkdir(name, folderMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	if err := parent.Chmod(name, folderMode); err != nil {
		return err
	}
	fi, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm() != folderMode {
		return fmt.Errorf("%s is %v after it was made, not a folder with mode %#o", dir, fi.Mode(), folderMode)
	}
	return nil
}
