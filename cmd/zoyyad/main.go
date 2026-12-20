// Command zoyyad is the zoyya daemon: the one process that decides, enforces
// and records. This slice opens the log, loads the config store, serves the
// local socket and answers `status`, `config show`, `audit list` and `audit
// check`; it runs as root, under the system's service manager.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	paths, err := config.DefaultPaths()
	if err == nil {
		err = run(ctx, transport.DefaultPath(), config.Options{Paths: paths})
	}
	if err != nil {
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

// run opens the log, loads the config store, listens on path and serves
// until ctx ends. The store looks at its files on its own and reads them all
// again on SIGHUP. SIGHUP is caught before anything else, so one that comes
// during the start waits as a reload instead of ending zoyyad. A log that
// does not open is said on stderr and zoyyad serves on without it:
// enforcement goes on, `status` names the problem, and `audit list` and
// `audit check` answer AUDIT_INVALID or LOG_FAILED. A log that does not close
// at the stop, in its deadline or at all, ends run with LOG_FAILED.
func run(ctx context.Context, path string, opts config.Options) (err error) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	// Asked before the log opens, because opening makes it.
	opts.RanBefore = store.Exists(opts.Paths.State)
	log, logErr := store.Open(ctx, store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if logErr != nil {
		fmt.Fprintln(os.Stderr, "zoyyad: the log is not open:", logErr)
	} else {
		defer func() { err = errors.Join(err, closeLog(log)) }()
	}
	ln, srv, cfg, err := listen(ctx, path, opts, log, logErr)
	if err != nil {
		return err
	}
	sctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		cfg.Run(sctx, 0, hup)
	}()
	err = srv.Serve(ctx, ln)
	cancel()
	<-watched
	return err
}

// closeLog closes the log at the stop. A log that does not close, because
// its disk did not take the rows in the deadline or for another reason, is
// LOG_FAILED: rows were lost.
func closeLog(log io.Closer) error {
	if err := log.Close(); err != nil {
		return out.Errf(out.LogFailed, "read the log with `zoyya service read`", "the log did not close: %v", err)
	}
	return nil
}

// listen loads the config store, makes the socket folder or takes the one
// there when it has mode 0755, then the socket and the server. The server
// serves the log, or answers with logErr, why it did not open. Listen
// changes the process umask around the bind, so no goroutine of zoyyad may
// make a file meanwhile: the log's only goroutine writes rows into files
// that are there already.
func listen(ctx context.Context, path string, opts config.Options, log *store.Store, logErr error) (*transport.Listener, *daemon.Server, *config.Store, error) {
	if path == "" {
		return nil, nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	cfg, err := config.New(ctx, opts)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := transport.MakeFolder(filepath.Dir(path)); err != nil {
		return nil, nil, nil, fmt.Errorf("the socket folder: %w", err)
	}
	ln, err := transport.Listen(path, transport.ListenConfig{})
	if err != nil {
		return nil, nil, nil, err
	}
	// No look at the callers' process tree is wired yet, so every caller is
	// unknown, which is never a person (Config.Ancestors).
	srv, err := daemon.New(daemon.Config{Version: version, Store: cfg, Audit: log, LogProblem: logErr})
	if err != nil {
		_ = ln.Close()
		return nil, nil, nil, err
	}
	return ln, srv, cfg, nil
}
