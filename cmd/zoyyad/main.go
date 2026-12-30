// Command zoyyad is the zoyya daemon: the one process that decides, enforces
// and records. This slice opens the log, loads the config store, serves the
// local socket and answers `status`, `doctor`, `config show`, `config get`,
// `config set`, `audit list`, `audit check`, `service stop` and `service
// uninstall`; on Linux it runs the sensor, which records each outgoing
// connect and holds back each new flow a deny or ask rule matches, looks at the processes above each caller for
// an AI agent, and runs the person check (polkit, or a typed code on the
// caller's terminal). It runs as root, under systemd on Linux: it
// says when it is ready, pings the watchdog, and exits with status 0 on
// SIGTERM and after a confirmed `service stop`, which systemd does not
// restart.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/geo"
	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/wayin"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if code, ok := helper(os.Args[1:], func() (bool, error) { return service.RemoveQueueTable(0) }, os.Stderr); ok {
		os.Exit(code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	paths, err := config.DefaultPaths()
	var sen sensor.Sensor
	if err == nil {
		sen, err = platformSensor()
	}
	if err == nil {
		notify := service.NotifierFromEnv(os.LookupEnv, os.Getpid())
		// The managed tier is the managed state in the state folder: a
		// device that `service management add` never linked has none.
		opts := config.Options{Paths: paths, Managed: managed.Source{Dir: paths.State}}
		err = run(ctx, transport.DefaultPath(), opts, sen, notify, platformCallers())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zoyyad:", err)
		os.Exit(exitCode(err))
	}
}

// helper runs the one argument zoyyad takes instead of serving,
// service.RemoveTableArg: the package scripts call it on a removal so the
// queue's table goes through netlink, also where the nft program is not
// installed. ok is false for any other arguments: zoyyad serves.
func helper(args []string, remove func() (bool, error), stderr io.Writer) (code int, ok bool) {
	if len(args) != 1 || args[0] != service.RemoveTableArg {
		return 0, false
	}
	if _, err := remove(); err != nil {
		fmt.Fprintln(stderr, "zoyyad:", err)
		return out.ExitError, true
	}
	return 0, true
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
// at the stop, in its deadline or at all, ends run with LOG_FAILED. The
// sensor sen (nil: none on this platform) runs beside the server, and each
// connect it sees goes into the log, with the host name DNS answers gave
// and whether zoyyad confirmed it.
//
// notify tells systemd when zoyyad is ready and when it stops, and pings the
// watchdog while it serves. who is how zoyyad tells who calls it.
func run(ctx context.Context, path string, opts config.Options, sen sensor.Sensor, notify service.Notifier, who callers) error {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	// Asked before the log opens, because opening makes it.
	opts.RanBefore = store.Exists(opts.Paths.State)
	log, logErr := store.Open(ctx, store.Options{Dir: opts.Paths.State, Owner: opts.Owner,
		Warn: func(l string) { fmt.Fprintln(os.Stderr, "zoyyad:", l) }})
	if logErr != nil {
		fmt.Fprintln(os.Stderr, "zoyyad: the log is not open:", logErr)
		return serve(ctx, path, opts, hup, nil, logErr, nil, sen, notify, who)
	}
	return serve(ctx, path, opts, hup, log, nil, log, sen, notify, who)
}

// callers is how zoyyad tells who calls it: the look at the processes
// above a caller for an AI agent, the person check, and how the caller's
// session reaches this machine. A zero callers looks at nothing, so every
// caller is unknown and never a person, and has no person check.
type callers struct {
	ancestors func(pid int32) (agent string, done bool)
	person    presence.Checker
	wayIn     func(ctx context.Context, pid int32) wayin.Way
}

// serve serves with the log, or with logErr, why it did not open, until ctx
// ends, then closes the log through closer (nil: no log to close). The
// sensor sen runs until the server stops; it starts after the socket is
// bound, because listen changes the umask. A confirmed `service stop` ends
// the serving as ctx does.
func serve(ctx context.Context, path string, opts config.Options, hup <-chan os.Signal, log *store.Store, logErr error, closer io.Closer, sen sensor.Sensor, notify service.Notifier, who callers) (err error) {
	if closer != nil {
		defer func() { err = errors.Join(err, closeLog(closer)) }()
	}
	ctx, stopSelf := context.WithCancel(ctx)
	defer stopSelf()
	// The lookups that confirm host names use Go's own resolver, which
	// reads /etc/resolv.conf: the machine's configured resolvers.
	lookups := names.NewPool(&net.Resolver{PreferGo: true})
	ln, srv, cfg, err := listen(ctx, path, opts, log, logErr, sen, lookups, stopSelf, who)
	if err != nil {
		return err
	}
	closeBeforeStrict(cfg, sen)
	sctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		cfg.Run(sctx, 0, hup)
	}()
	// The watchdog is pinged only once zoyyad said it is ready: systemd
	// takes the first message as the answer to the start.
	var ready atomic.Bool
	obs := &daemon.Observer{Log: log, Rules: rulesOf(cfg), Policy: policyOf(cfg), Lookups: lookups, Facts: platformFacts(),
		Accounts: account.System(),
		Beat:     heartbeat(sen, notify, ready.Load).Beat}
	observed := make(chan struct{})
	go func() {
		defer close(observed)
		obs.Run(sctx)
	}()
	sensed := runSensor(sctx, sen, obs)
	pruned := runPrune(sctx, log, cfg)
	// The daily pull of the managed policy: it fetches nothing until
	// `service management add` linked a place.
	pulled := make(chan struct{})
	go func() {
		defer close(pulled)
		srv.RunPulls(sctx, time.Hour)
	}()
	// Ready only once the sensor holds the fail state of the mode the
	// config store read (with its trust check) in listen: the unit comes
	// before network-pre.target, so at boot no interface is up before it.
	waitArmed(ctx, sen)
	// A failed message to systemd is no reason to stop: under Type=notify
	// systemd says the start failed, and outside systemd there is none.
	_ = notify.Ready()
	ready.Store(true)
	err = srv.Serve(ctx, ln)
	// Said before the teardown, so a slow one is not taken for a missed
	// watchdog ping, which systemd would restart.
	_ = notify.Stopping()
	cancel()
	<-watched
	<-sensed
	<-observed
	<-pruned
	<-pulled
	return err
}

// armWait is the longest zoyyad waits at its start for the sensor to hold
// the fail state before it tells systemd it is ready. A sensor that has not
// armed by then cannot hold the boot: zoyyad says it is ready and serves,
// and doctor names the sensor's state. It is well under the unit's start
// timeout, so systemd never takes a slow arming for a failed start.
var armWait = 30 * time.Second

// waitArmed waits until sen holds its fail state, for at most armWait or
// until ctx ends. A sensor without a fail state of its own is not waited
// for.
func waitArmed(ctx context.Context, sen sensor.Sensor) {
	a, ok := sen.(sensor.Armer)
	if !ok {
		return
	}
	t := time.NewTimer(armWait)
	defer t.Stop()
	select {
	case <-a.Armed():
	case <-t.C:
		fmt.Fprintf(os.Stderr, "zoyyad: the sensor did not hold the fail state within %v; ready without it\n", armWait)
	case <-ctx.Done():
	}
}

// policyOf returns, at each call, what the mode in force in cfg and its
// switches ask: the mode the files name when this release carries it,
// else silent-allow; the fail action of the mode whose fail state holds
// (the mode that comes back while block-all waits for its confirmation);
// and allow-dns and allow-localhost.
func policyOf(cfg *config.Store) func() daemon.Policy {
	return func() daemon.Policy { return policyIn(cfg.Current()) }
}

// policyIn is what the mode in force in snap and its switches ask.
func policyIn(snap *config.Snapshot) daemon.Policy {
	on := func(key string) bool {
		v, ok := snap.Settings().Get(key)
		return ok && v.Text == "on"
	}
	return daemon.Policy{
		Mode:           config.ModeInForce(snap.Mode()),
		FailClosed:     config.FailAction(config.ModeInForce(snap.FailMode())) == "closed",
		AllowDNS:       on("allow-dns"),
		AllowLocalhost: on("allow-localhost"),
	}
}

// closeBeforeStrict has sen close its queue before a snapshot whose fail
// state is closed is put in force over one whose fail state is open, so a
// full queue passes nothing once a strict mode is reported active. The ways
// back to an open state are not held: the queue follows them on its own.
func closeBeforeStrict(cfg *config.Store, sen sensor.Sensor) {
	c, ok := sen.(sensor.FullCloser)
	if !ok {
		return
	}
	cfg.OnSwap(func(prev, next *config.Snapshot) func() {
		if !config.ClosesFail(prev, next) {
			return nil
		}
		p := policyIn(next)
		return c.CloseFull(sensor.FailState{Closed: true, AllowDNS: p.AllowDNS, AllowLocalhost: p.AllowLocalhost})
	})
}

// heartbeat is what the decision loop (Observer.Run) tells after each
// pass: the heartbeat in the sensor's kernel part, when it has one, and the
// watchdog's ping, when the unit has a watchdog. Nothing else pings it, so
// a stuck decision loop is a missed ping, and systemd restarts zoyyad.
//
// ready says whether zoyyad told systemd it is ready; no ping goes before.
func heartbeat(sen sensor.Sensor, notify service.Notifier, ready func() bool) *daemon.Heartbeat {
	h := &daemon.Heartbeat{Every: daemon.BeatEvery}
	if b, ok := sen.(sensor.Beater); ok {
		h.Write = b.Beat
	}
	if notify.Watchdog() > 0 {
		h.Ping = func() error {
			if !ready() {
				return nil
			}
			return notify.Ping()
		}
	}
	return h
}

// runPrune prunes log every store.PruneEvery, with the retention in force in
// cfg, until ctx ends, and closes the channel it returns when it stopped.
// With no log there is nothing to prune.
func runPrune(ctx context.Context, log *store.Store, cfg *config.Store) <-chan struct{} {
	done := make(chan struct{})
	if log == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		log.RunPrune(ctx, store.PruneEvery, retentionOf(cfg))
	}()
	return done
}

// retentionOf returns the retention in force in cfg at each call; 0, the
// store's default, when it cannot be read.
func retentionOf(cfg *config.Store) func() time.Duration {
	return func() time.Duration {
		v, ok := cfg.Current().Settings().Get("retention")
		if !ok {
			return 0
		}
		e, err := rules.ParseExpiry(v.Text)
		if err != nil || e.Kind != rules.ExpiresAfter {
			return 0
		}
		return e.Span
	}
}

// rulesOf returns the rules in force in cfg, with the query of the active
// profile, at each call.
func rulesOf(cfg *config.Store) func() (*rules.Matcher, rules.Query) {
	return func() (*rules.Matcher, rules.Query) {
		snap := cfg.Current()
		profile, _ := snap.Settings().Get("profile")
		return snap.Matcher(), rules.Query{Profile: profile.Text, Now: time.Now()}
	}
}

// runSensor runs sen into sink until ctx ends, and closes the channel it
// returns when the sensor has stopped. A sensor that cannot run is said on
// stderr and in doctor; zoyyad serves on without it.
func runSensor(ctx context.Context, sen sensor.Sensor, sink sensor.Sink) <-chan struct{} {
	done := make(chan struct{})
	if sen == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		if err := sen.Run(ctx, sink); err != nil {
			fmt.Fprintln(os.Stderr, "zoyyad: the sensor does not run:", err)
		}
	}()
	return done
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

// recordIn writes the row of a change no command makes into log, as a final
// row: the change takes effect once the row is on disk. With no log, every
// row is refused with logErr, why the log did not open.
func recordIn(log *store.Store, logErr error) config.Recorder {
	return func(ctx context.Context, c config.Change) error {
		if log == nil {
			return fmt.Errorf("the log is not open: %w", logErr)
		}
		args := []store.Arg{{Name: "file", Value: c.File}}
		if len(c.Held) > 0 {
			args = append(args, store.Arg{Name: "held", Value: strings.Join(c.Held, "; ")})
		}
		_, err := log.Audit(ctx, store.Entry{Who: store.Who(c.By), Command: c.Command, Args: args,
			Outcome: store.OutcomeOK, StateBefore: c.Before, StateAfter: c.After})
		return err
	}
}

// countryFile is where the deb and rpm install the country database.
var countryFile = "/usr/share/zoyya/dbip-country-lite.mmdb"

// openCountries opens the country database at path. A file that is not
// there is no problem (nil, nil): every address is then in the country
// unknown, and doctor says the database is missing.
func openCountries(path string) (*geo.DB, error) {
	db, err := geo.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return db, err
}

// listen loads the config store, makes the socket folder or takes the one
// there when it has mode 0755, then the socket and the server. The server
// serves the log, or answers with logErr, why it did not open; the config
// store records into the log each change no command makes. Listen changes
// the process umask around the bind, so no goroutine of zoyyad may make a
// file meanwhile: the log's only goroutine writes rows into files that are
// there already.
//
// stop ends the serving once a person confirmed `service stop`; who tells
// who calls.
func listen(ctx context.Context, path string, opts config.Options, log *store.Store, logErr error, sen sensor.Sensor, lookups *names.Pool, stop func(), who callers) (*transport.Listener, *daemon.Server, *config.Store, error) {
	if path == "" {
		return nil, nil, nil, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
			"zoyyad does not run on this system yet")
	}
	opts.Record = recordIn(log, logErr)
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
	// zoyyad's own path is the one its connections show, so `connection
	// list --hide-self` leaves them out; when the system does not give it,
	// none are.
	self, _ := os.Executable()
	countries, countriesErr := openCountries(countryFile)
	srv, err := daemon.New(daemon.Config{Version: version, Store: cfg, Audit: log, LogProblem: logErr,
		Countries: countries, CountriesProblem: countriesErr, Paths: opts.Paths, Owner: opts.Owner, Sensor: sen, Lookups: lookups, Stop: stop, Self: self, ProgramPath: platformProgramPath(),
		Ancestors: who.ancestors, Person: who.person, WayIn: who.wayIn})
	if err != nil {
		_ = ln.Close()
		return nil, nil, nil, err
	}
	return ln, srv, cfg, nil
}
