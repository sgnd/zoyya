//go:build linux || darwin

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/geo/geotest"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
	"github.com/sgnd/zoyya/internal/store"
)

func TestZoyyadAnswersStatus(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	ln, srv, _, err := listen(context.Background(), path, storeOptions(dir), nil, nil, nil, nil, nil, callers{})
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("socket folder: %v %v", fi, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	c, err := transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	req := api.Request{API: api.Version, ID: api.NewID(), Command: "status"}
	resp, err := api.Exchange(dctx, c, req, nil)
	_ = c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ID != req.ID || resp.Meta.Version != version {
		t.Fatalf("answer %+v", resp)
	}
	data, _ := resp.Data.(map[string]any)
	if data["service"] != "running" {
		t.Fatalf("data %v", resp.Data)
	}
	// No process-tree check is wired, so the caller is unknown.
	if caller, _ := data["caller"].(map[string]any); caller["kind"] != "unknown" {
		t.Fatalf("caller %v; want unknown", data["caller"])
	}

	c, err = transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	req = api.Request{API: api.Version, ID: api.NewID(), Command: "config show"}
	resp, err = api.Exchange(dctx, c, req, nil)
	_ = c.Close()
	if err != nil || !resp.OK {
		t.Fatalf("config show: %+v %v", resp, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("zoyyad did not stop")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the socket is left after the stop: %v", err)
	}
}

func TestZoyyadRefusesAFolderOthersCanWrite(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if ln, _, _, err := listen(context.Background(), filepath.Join(dir, "zoyyad.sock"), storeOptions(dir), nil, nil, nil, nil, nil, callers{}); err == nil {
		_ = ln.Close()
		t.Fatal("zoyyad started in a folder every account can write")
	}
}

func TestZoyyadRunStopsTheStoreWithTheService(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), storeOptions(dir), nil, service.Notifier{}, callers{})
	}()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after its context ended")
	}
	// run opened the log in the state folder, which it made private.
	for p, mode := range map[string]os.FileMode{
		filepath.Join(dir, "state"):             0o700,
		filepath.Join(dir, "state", "zoyya.db"): 0o600,
	} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v; want mode %04o", p, fi, err, mode)
		}
	}
}

// After a first run, deleting the last good copies must not let a hand edit
// apply whole: the log shows zoyyad ran before, so the base is the strictest.
func TestZoyyadJudgesAMissingCopyAfterAnEarlierRunAsUnusable(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")
	opts := storeOptions(dir)
	serveOnce(t, path, opts, func(context.Context, net.Conn) {})

	if err := os.RemoveAll(filepath.Join(dir, "state", config.LastGoodDir)); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "etc", config.RulesFile)
	loose := "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n"
	if err := os.MkdirAll(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte(loose), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rulesPath, 0o644); err != nil {
		t.Fatal(err)
	}
	serveOnce(t, path, opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "config show"}, nil)
		if err != nil || !resp.OK {
			t.Fatalf("config show: %+v %v", resp, err)
		}
		b, _ := json.Marshal(resp.Data)
		var data config.ShowData
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		var rulesSeen, modeSeen bool
		for _, f := range data.Files {
			if f.Name == config.RulesFile {
				rulesSeen = true
				if len(f.Held) != 2 {
					t.Fatalf("rules.toml %+v; want the strictest base with the loosening held", f)
				}
			}
		}
		for _, s := range data.Settings {
			if s.Key == "mode" {
				modeSeen = true
				if s.Value != "silent-deny" {
					t.Fatalf("mode %v; want silent-deny, the strictest", s.Value)
				}
			}
		}
		if !rulesSeen || !modeSeen {
			t.Fatalf("config show has rules.toml %v and mode %v; want both", rulesSeen, modeSeen)
		}
	})
}

// A log whose tail was cut is found at start and not hidden: zoyyad serves
// on, `audit check` answers AUDIT_INVALID and `status` names it.
func TestZoyyadReportsATamperedLogFoundAtStart(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := storeOptions(dir)
	log, err := store.Open(context.Background(), store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if _, err := log.Audit(context.Background(), store.Entry{Who: store.WhoPerson, Command: "rule create", Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(opts.Paths.State, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("DELETE FROM audit WHERE seq >= 3")
	if cerr := db.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}

	serveOnce(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "audit check"}, nil)
		if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "AUDIT_INVALID" {
			t.Fatalf("audit check: %+v %v; want AUDIT_INVALID", resp, err)
		}
		// The first row cut off, not the head.
		const want = "the record of changes does not check from row 3: the head in meta is row 4, the last row is 2"
		if resp.Error.Message != want {
			t.Fatalf("audit check: %q; want %q", resp.Error.Message, want)
		}
	})
	serveOnce(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "status"}, nil)
		if err != nil || !resp.OK {
			t.Fatalf("status: %+v %v", resp, err)
		}
		b, _ := json.Marshal(resp.Data)
		var data api.StatusData
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		if data.Log == nil || data.Log.State != "invalid" || data.Log.Problem == "" {
			t.Fatalf("status log %+v; want invalid with the problem", data.Log)
		}
	})
}

// serveOnce runs zoyyad until it answers on path, hands one connection to
// use, then stops it.
func serveOnce(t *testing.T, path string, opts config.Options, use func(context.Context, net.Conn)) {
	t.Helper()
	serveOnceWith(t, path, opts, nil, use)
}

// serveOnceWith is serveOnce with the sensor sen.
func serveOnceWith(t *testing.T, path string, opts config.Options, sen sensor.Sensor, use func(context.Context, net.Conn)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, path, opts, sen, service.Notifier{}, callers{}) }()
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dcancel()
	var c net.Conn
	for {
		var err error
		if c, err = transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())}); err == nil {
			break
		}
		select {
		case <-dctx.Done():
			cancel()
			t.Fatalf("zoyyad did not answer: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	use(dctx, c)
	_ = c.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// hupDuringStart sends SIGHUP to this process on its first call, which
// config.New makes while zoyyad starts, before the socket is bound. Its
// second call is a reload or a poll of the running daemon.
type hupDuringStart struct {
	mu    sync.Mutex
	calls int
	again chan struct{}
}

func (h *hupDuringStart) Managed(context.Context) (config.Managed, error) {
	h.mu.Lock()
	h.calls++
	n := h.calls
	h.mu.Unlock()
	switch n {
	case 1:
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			return config.Managed{}, err
		}
		// Without a handler the signal ends the process by now.
		time.Sleep(200 * time.Millisecond)
	case 2:
		close(h.again)
	}
	return config.Managed{}, nil
}

// A SIGHUP that arrives while zoyyad starts is a reload like any other; the
// default action of the signal would end zoyyad.
func TestASIGHUPDuringTheStartDoesNotEndZoyyad(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	src := &hupDuringStart{again: make(chan struct{})}
	opts := storeOptions(dir)
	opts.Managed = src

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), opts, nil, service.Notifier{}, callers{})
	}()
	select {
	case <-src.again:
	case err := <-done:
		t.Fatalf("run returned during the start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("zoyyad did not ask the managed source again after the start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after its context ended")
	}
}

// storeOptions puts the config store in dir, owned by the test's account.
func storeOptions(dir string) config.Options {
	return config.Options{Owner: uint32(os.Getuid()),
		Paths: config.Paths{Dir: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state")}}
}

// zoyyad exits with the exit code the catalog gives an error's code, as
// zoyya does: PLATFORM_UNSUPPORTED is 2, an error without a code is 1.
func TestZoyyadExitsWithTheCodesExit(t *testing.T) {
	_, _, _, err := listen(context.Background(), "", config.Options{}, nil, nil, nil, nil, nil, callers{})
	if got := exitCode(err); got != 2 {
		t.Errorf("PLATFORM_UNSUPPORTED: exit %d; want 2 (err %v)", got, err)
	}
	if got := exitCode(errors.New("listening failed")); got != 1 {
		t.Errorf("an error without a code: exit %d; want 1", got)
	}
	// A typed error built without Errf has no exit code set; an error never
	// exits 0.
	if got := exitCode(&out.Error{Code: string(out.PlatformUnsupported)}); got != 1 {
		t.Errorf("a typed error without an exit code: exit %d; want 1", got)
	}
}

// A log that does not close at the stop, such as one whose disk did not take
// the queued rows in the deadline, ends zoyyad with LOG_FAILED, exit 5.
func TestZoyyadExitsWithLogFailedWhenTheLogDoesNotClose(t *testing.T) {
	stuck := closer(func() error { return fmt.Errorf("%w: 3 rows dropped", store.ErrCloseTimeout) })
	err := closeLog(stuck)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.LogFailed) || exitCode(err) != 5 {
		t.Fatalf("closeLog = %v (exit %d); want LOG_FAILED, exit 5", err, exitCode(err))
	}
	if err := closeLog(closer(func() error { return nil })); err != nil {
		t.Fatalf("closeLog of a log that closed: %v", err)
	}
}

type closer func() error

func (c closer) Close() error { return c() }

// The close at the stop is wired: a log that does not close ends the run
// with LOG_FAILED, exit 5, also when serving went well.
func TestZoyyadServeEndsWithLogFailedWhenTheLogDoesNotClose(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := storeOptions(dir)
	log, err := store.Open(context.Background(), store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	stuck := closer(func() error { return fmt.Errorf("%w: 3 rows dropped", store.ErrCloseTimeout) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // serve, then stop at once
	err = serve(ctx, filepath.Join(dir, "run", "zoyyad.sock"), opts, nil, log, nil, stuck, nil, service.Notifier{}, callers{})
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.LogFailed) || exitCode(err) != 5 {
		t.Fatalf("serve = %v (exit %d); want LOG_FAILED, exit 5", err, exitCode(err))
	}
}

// A hand edit zoyyad takes gets its row in the audit, by the file.
func TestZoyyadRecordsAHandEditInTheAudit(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := storeOptions(dir)
	rulesPath := filepath.Join(dir, "etc", config.RulesFile)
	if err := os.MkdirAll(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("mode = \"silent-deny\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rulesPath, 0o644); err != nil {
		t.Fatal(err)
	}
	serveOnce(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, func(context.Context, net.Conn) {})
	// The row has no account: only an admin sees it in `audit list`, so the
	// test reads the log itself.
	log, err := store.Open(context.Background(), store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	page, err := log.List(context.Background(), store.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rows := page.Rows
	if len(rows) != 1 {
		t.Fatalf("rows %+v; want the hand edit", rows)
	}
	r := rows[0]
	if r.Who != store.WhoFile || r.Command != config.CommandHandEdit || r.Outcome != store.OutcomeOK ||
		string(r.Args) != `{"file":"rules.toml"}` || r.StateBefore == r.StateAfter {
		t.Fatalf("row %+v", r)
	}
}

// With no log, a change no command makes has no row: the recorder says why.
func TestTheRecorderWithoutALogSaysWhy(t *testing.T) {
	err := recordIn(nil, errors.New("disk error"))(context.Background(), config.Change{By: config.ByFile})
	if err == nil || !strings.Contains(err.Error(), "the log is not open: disk error") {
		t.Fatalf("record = %v", err)
	}
}

// A service manager may start zoyyad with a strict umask. The socket folder
// zoyyad makes must still be 0755, or no account but root reaches the socket.
func TestTheSocketFolderIs0755UnderAStrictUmask(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	old := syscall.Umask(0o077)
	ln, _, _, err := listen(context.Background(), path, storeOptions(dir), nil, nil, nil, nil, nil, callers{})
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("socket folder mode = %v; want a folder with 0755", fi.Mode())
	}
}

// Under systemd zoyyad says it is ready once its socket answers, pings the
// watchdog while it serves, and says it stops before it exits.
func TestZoyyadTellsSystemdReadyPingsAndStopping(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	notifyPath := filepath.Join(dir, "n")
	nc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	env := map[string]string{"NOTIFY_SOCKET": notifyPath, "WATCHDOG_USEC": "100000"}
	notify := service.NotifierFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, os.Getpid())
	sock := filepath.Join(dir, "run", "zoyyad.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	// A sensor whose stop takes a while: STOPPING=1 must come before it ends.
	slow := &slowSensor{stopped: make(chan struct{})}
	go func() { done <- run(ctx, sock, storeOptions(dir), slow, notify, callers{}) }()

	read := func() string {
		_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, 64)
		n, err := nc.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	if got := read(); got != "READY=1" {
		t.Fatalf("first message %q, want READY=1", got)
	}
	// Ready means the socket answers.
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("ready before the socket: %v", err)
	}
	if got := read(); got != "WATCHDOG=1" {
		t.Fatalf("second message %q, want a watchdog ping", got)
	}
	cancel()
	for {
		got := read()
		if got == "STOPPING=1" {
			break
		}
		if got != "WATCHDOG=1" {
			t.Fatalf("message %q", got)
		}
	}
	select {
	case <-slow.stopped:
		t.Fatal("STOPPING=1 came after the teardown")
	default:
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// slowSensor takes half a second to stop, as a sensor with much to close
// may, and says when it has stopped.
type slowSensor struct{ stopped chan struct{} }

func (s *slowSensor) Run(ctx context.Context, _ sensor.Sink) error {
	<-ctx.Done()
	time.Sleep(500 * time.Millisecond)
	close(s.stopped)
	return nil
}

func (s *slowSensor) Checks() []sensor.Check { return nil }

// beatingSensor is a sensor with a kernel part that takes the heartbeat.
type beatingSensor struct {
	sensor.Fake
	beats sync.WaitGroup
	n     atomic.Int64
}

func (s *beatingSensor) Beat() error {
	if s.n.Add(1) == 2 {
		s.beats.Done()
	}
	return nil
}

// zoyyad gives a sensor that takes the heartbeat its beats from the
// decision loop, and pings the watchdog only when the unit has one.
func TestZoyyadBeatsIntoTheSensor(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sen := &beatingSensor{}
	sen.beats.Add(1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), storeOptions(dir), sen, service.Notifier{}, callers{})
	}()
	sen.beats.Wait() // the start's beat, then an idle tick's
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	n := sen.n.Load()
	time.Sleep(2 * daemon.IdleTick)
	if sen.n.Load() != n {
		t.Fatal("the sensor got a beat after zoyyad ended")
	}
	if h := heartbeat(sen, service.Notifier{}, func() bool { return true }); h.Write == nil || h.Ping != nil {
		t.Fatalf("heartbeat: write %v, ping %v; want a write and no ping without a watchdog", h.Write != nil, h.Ping != nil)
	}
	if h := heartbeat(&sensor.Fake{}, service.Notifier{}, func() bool { return true }); h.Write != nil {
		t.Fatal("a sensor without a kernel part got a write")
	}
}

// armingSensor is a sensor whose kernel part holds a fail state: it is
// armed once the test closes armed.
type armingSensor struct {
	sensor.Fake
	armed chan struct{}
}

func (s *armingSensor) Armed() <-chan struct{} { return s.armed }

// End-to-end check 9, zoyyad's part: under systemd zoyyad says it is ready
// only once its sensor holds the fail state, so network-pre.target, which
// the unit comes before, waits for it. No watchdog ping goes before it.
func TestZoyyadIsReadyOnlyOnceTheFailStateIsArmed(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	notifyPath := filepath.Join(dir, "n")
	nc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	env := map[string]string{"NOTIFY_SOCKET": notifyPath, "WATCHDOG_USEC": "100000"}
	notify := service.NotifierFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, os.Getpid())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &armingSensor{armed: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), storeOptions(dir), s, notify, callers{})
	}()

	b := make([]byte, 64)
	_ = nc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := nc.Read(b); err == nil {
		t.Fatalf("%q before the fail state was armed", b[:n])
	}
	close(s.armed)
	_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := nc.Read(b)
	if err != nil || string(b[:n]) != "READY=1" {
		t.Fatalf("after the arming: %q, %v; want READY=1", b[:n], err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A sensor that never arms cannot hold the start: zoyyad says it is ready
// after armWait, serves, and doctor names the sensor's state.
func TestZoyyadIsReadyAfterTheArmingWaitEnds(t *testing.T) {
	old := armWait
	armWait = 200 * time.Millisecond
	t.Cleanup(func() { armWait = old })
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	notifyPath := filepath.Join(dir, "n")
	nc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	env := map[string]string{"NOTIFY_SOCKET": notifyPath}
	notify := service.NotifierFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, os.Getpid())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), storeOptions(dir), &armingSensor{armed: make(chan struct{})}, notify, callers{})
	}()
	b := make([]byte, 64)
	_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := nc.Read(b)
	if err != nil || string(b[:n]) != "READY=1" {
		t.Fatalf("%q, %v; want READY=1 after the wait", b[:n], err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// unitSeconds reads key=<n>s from the unit zoyyad is installed with.
func unitSeconds(t *testing.T, key string) time.Duration {
	t.Helper()
	for _, l := range strings.Split(service.Unit("/usr/bin/zoyyad"), "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				t.Fatalf("%s=%s: %v", key, v, err)
			}
			return d
		}
	}
	t.Fatalf("the unit has no %s", key)
	return 0
}

// systemd runs the watchdog only once the start completed
// (systemd.service(5), WatchdogSec=), so while zoyyad waits for the
// arming the limit is TimeoutStartSec. It must outlast the longest wait,
// with room for the rest of the start, or a slow arming fails the boot.
func TestTheStartTimeoutOutlastsTheArmingWait(t *testing.T) {
	const margin = 15 * time.Second
	if start := unitSeconds(t, "TimeoutStartSec"); start < armWait+margin {
		t.Fatalf("TimeoutStartSec=%v, want at least the arming wait %v plus %v", start, armWait, margin)
	}
}

func TestOpenCountries(t *testing.T) {
	db, err := openCountries(filepath.Join(t.TempDir(), "none.mmdb"))
	if db != nil || err != nil {
		t.Fatalf("a missing file: %v, %v", db, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := os.WriteFile(bad, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if db, err := openCountries(bad); db != nil || err == nil {
		t.Fatalf("a damaged file: %v, %v", db, err)
	}
	db, err = openCountries(geotest.File(t, map[string]string{"8.8.8.0/24": "US"}))
	if err != nil || db.Country(netip.MustParseAddr("8.8.8.8")) != "US" {
		t.Fatalf("a good file: %v", err)
	}
}
