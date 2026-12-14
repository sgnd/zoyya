// Command zoyyad is the zoyya daemon: the one process that decides, enforces
// and records. This slice opens the log, loads the config store, serves the
// local socket and answers `status`, `config show`, `audit list` and `audit
// check`; it runs as root, under the system's service manager.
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
		os.Exit(1)
	}
}

// run opens the log, loads the config store, listens on path and serves
// until ctx ends. The store looks at its files on its own and reads them all
// again on SIGHUP. A log that does not open is said on stderr and zoyyad
// serves on without it: enforcement goes on, `status` names the problem, and
// `audit list` and `audit check` answer AUDIT_INVALID or LOG_FAILED.
func run(ctx context.Context, path string, opts config.Options) error {
	// Asked before the log opens, because opening makes it.
	opts.RanBefore = store.Exists(opts.Paths.State)
	log, logErr := store.Open(ctx, store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if logErr != nil {
		fmt.Fprintln(os.Stderr, "zoyyad: the log is not open:", logErr)
	} else {
		defer func() { _ = log.Close() }()
	}
	ln, srv, cfg, err := listen(ctx, path, opts, log, logErr)
	if err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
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

// listen loads the config store, makes the socket folder when it is missing,
// then the socket and the server. The server serves the log, or answers with
// logErr, why it did not open. A folder that is there already is checked,
// never changed.
func listen(ctx context.Context, path string, opts config.Options, log *store.Store, logErr error) (*transport.Listener, *daemon.Server, *config.Store, error) {
	if path == "" {
		return nil, nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	cfg, err := config.New(ctx, opts)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, nil, nil, fmt.Errorf("making the socket folder: %w", err)
	}
	ln, err := transport.Listen(path, transport.ListenConfig{})
	if err != nil {
		return nil, nil, nil, err
	}
	// No look at the callers' process tree is wired yet, so every caller
	// counts as an agent (Config.AgentOf).
	srv, err := daemon.New(daemon.Config{Version: version, Store: cfg, Audit: log, LogProblem: logErr, Paths: opts.Paths, Owner: opts.Owner})
	if err != nil {
		_ = ln.Close()
		return nil, nil, nil, err
	}
	return ln, srv, cfg, nil
}
