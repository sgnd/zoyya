//go:build linux || darwin

package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/sgnd/zoyya/internal/sensor"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/tier"
)

func me() uint32 { return uint32(os.Geteuid()) }

// noAgent is a look at the processes above the peer that reached the first
// process of the system and found no agent.
func noAgent(int32) (string, bool) { return "", true }

// lookUnfinished is a look that stopped before the first process.
func lookUnfinished(int32) (string, bool) { return "", false }

// asUID reports every peer as the account uid, with its real process id: the
// kernel of a test cannot make a peer of another account.
func asUID(uid uint32) func(net.Conn) (transport.Peer, error) {
	return func(c net.Conn) (transport.Peer, error) {
		p, err := transport.PeerOf(c)
		p.UID = uid
		return p, err
	}
}

type harness struct {
	t      *testing.T
	path   string
	srv    *Server
	cancel context.CancelFunc
	done   chan error
	// show takes a prompt of the person check; nil: a prompt is an error.
	show func(api.Prompt) error
}

// start serves cfg on a fresh socket. setup registers test handlers before
// serving.
func start(t *testing.T, cfg Config, setup func(*Server)) *harness {
	t.Helper()
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	ln, err := transport.Listen(path, transport.ListenConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version == "" {
		cfg.Version = "test"
	}
	srv, err := New(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	if setup != nil {
		setup(srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{t: t, path: path, srv: srv, cancel: cancel, done: make(chan error, 1)}
	go func() { h.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(h.stop)
	return h
}

// stop shuts the server down and waits for Serve to return.
func (h *harness) stop() {
	h.cancel()
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Errorf("Serve: %v", err)
		}
		h.done <- nil // a second stop returns at once
	case <-time.After(10 * time.Second):
		h.t.Fatal("Serve did not return")
	}
}

func (h *harness) dial() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return transport.Dial(ctx, h.path, transport.DialConfig{ServerUID: me()})
}

func request(command string, agent bool) api.Request {
	return api.Request{API: api.Version, ID: api.NewID(), Command: command, Caller: api.Claim{Agent: agent}}
}

func (h *harness) call(req api.Request) (api.Response, error) {
	c, err := h.dial()
	if err != nil {
		return api.Response{}, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return api.Exchange(ctx, c, req, h.show)
}

func (h *harness) mustCall(req api.Request) api.Response {
	h.t.Helper()
	resp, err := h.call(req)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp
}

// raw sends b as it is and reads the answer line.
func (h *harness) raw(b []byte) api.Response {
	h.t.Helper()
	c, err := h.dial()
	if err != nil {
		h.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() { _, _ = c.Write(b) }() // the server may stop reading early
	line, err := bufio.NewReaderSize(c, 1<<16).ReadBytes('\n')
	if err != nil {
		h.t.Fatalf("no answer: %v", err)
	}
	var resp api.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		h.t.Fatalf("answer %q: %v", line, err)
	}
	return resp
}

func wantCode(t *testing.T, resp api.Response, code out.Code) {
	t.Helper()
	if code == "" {
		if !resp.OK || resp.Error != nil {
			t.Fatalf("want ok, got error %+v", resp.Error)
		}
		return
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != string(code) {
		t.Fatalf("want %s, got ok=%v error=%+v", code, resp.OK, resp.Error)
	}
	if resp.Data != nil {
		t.Fatalf("a refused request carries data: %v", resp.Data)
	}
}

func statusOf(t *testing.T, resp api.Response) api.StatusData {
	t.Helper()
	wantCode(t, resp, "")
	b, err := json.Marshal(resp.Data)
	if err != nil {
		t.Fatal(err)
	}
	var sd api.StatusData
	if err := json.Unmarshal(b, &sd); err != nil {
		t.Fatal(err)
	}
	return sd
}

func TestStatusEndToEnd(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	req := request("status", false)
	resp := h.mustCall(req)
	if resp.ID != req.ID || resp.Command != "status" || resp.Meta.Contract != out.Contract || resp.Meta.Version != "test" {
		t.Fatalf("envelope %+v", resp)
	}
	sd := statusOf(t, resp)
	account := "user"
	if me() == 0 {
		account = "admin"
	}
	want := api.StatusData{Service: "running", Version: "test", API: api.Version,
		Caller: api.CallerData{Account: account, UID: me(), Kind: "script"},
		Person: &api.PersonData{Kind: "none", Stops: "every person-tier change: none can be confirmed",
			CannotStop: "nothing", Problem: "this zoyyad has no person check"}}
	if !reflect.DeepEqual(sd, want) {
		t.Fatalf("status = %+v; want %+v", sd, want)
	}
}

// A queue that ended in a strict mode is a fault of the sensor: status
// says the service is degraded, not running. Any other sensor line keeps
// it running.
func TestAFailedQueueMakesTheServiceDegraded(t *testing.T) {
	for _, tc := range []struct {
		status sensor.Status
		want   string
	}{
		{sensor.Fail, "degraded"},
		{sensor.OK, "running"},
		{sensor.NotInstalled, "running"},
	} {
		h := start(t, Config{Ancestors: noAgent, Sensor: &sensor.Fake{Found: []sensor.Check{
			{Name: sensor.QueueCheckName, Status: tc.status, Message: "x"},
		}}}, nil)
		if sd := statusOf(t, h.mustCall(request("status", false))); sd.Service != tc.want {
			t.Errorf("queue status %d: service %q, want %q", tc.status, sd.Service, tc.want)
		}
	}
}

func TestEveryCallerIsUnknownWithoutAProcessTreeCheck(t *testing.T) {
	h := start(t, Config{}, nil)
	sd := statusOf(t, h.mustCall(request("status", false)))
	if sd.Caller.Kind != "unknown" || sd.Caller.Agent != "" {
		t.Fatalf("caller = %+v; want unknown", sd.Caller)
	}
}

func TestACallerWhoseLookDidNotFinishIsUnknown(t *testing.T) {
	h := start(t, Config{Ancestors: lookUnfinished}, nil)
	sd := statusOf(t, h.mustCall(request("status", false)))
	if sd.Caller.Kind != "unknown" {
		t.Fatalf("caller = %+v; want unknown", sd.Caller)
	}
}

// Without a process id from the kernel there is nothing to look at: the
// caller is unknown, and the look does not run.
func TestACallerWithoutAProcessIDIsUnknown(t *testing.T) {
	var looked atomic.Bool
	h := start(t, Config{
		Ancestors: func(int32) (string, bool) { looked.Store(true); return "", true },
		PeerOf: func(c net.Conn) (transport.Peer, error) {
			p, err := transport.PeerOf(c)
			p.PID = 0
			return p, err
		},
	}, nil)
	sd := statusOf(t, h.mustCall(request("status", false)))
	if sd.Caller.Kind != "unknown" || looked.Load() {
		t.Fatalf("caller = %+v, looked %v; want unknown and no look", sd.Caller, looked.Load())
	}
}

func TestTheProcessTreeCheckGetsThePeersPID(t *testing.T) {
	var got atomic.Int32
	h := start(t, Config{Ancestors: func(pid int32) (string, bool) { got.Store(pid); return "", true }}, nil)
	statusOf(t, h.mustCall(request("status", false)))
	if got.Load() != int32(os.Getpid()) {
		t.Fatalf("Ancestors got pid %d; want %d", got.Load(), os.Getpid())
	}
}

func TestAgentFlagCannotBeClearedByTheMessage(t *testing.T) {
	h := start(t, Config{Ancestors: func(int32) (string, bool) { return "Claude Code", false }}, nil)
	sd := statusOf(t, h.mustCall(request("status", false)))
	if sd.Caller.Kind != "agent" || sd.Caller.Agent != "Claude Code" {
		t.Fatalf("caller.agent false cleared the mark: %+v", sd.Caller)
	}
	// No field says "person": a message that tries is refused whole.
	line := `{"api":1,"id":"` + api.NewID() + `","command":"status","caller":{"agent":false,"person":true}}` + "\n"
	wantCode(t, h.raw([]byte(line)), out.CodeUsage)
}

func TestACallerMayMarkItselfAnAgent(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	sd := statusOf(t, h.mustCall(request("status", true)))
	if sd.Caller.Kind != "agent" || sd.Caller.Agent != agentSaid {
		t.Fatalf("caller = %+v; want an agent", sd.Caller)
	}
}

// A peer of another account is a user, whatever it sends: it reads, and
// a change needs admin rights.
func TestAPeerOfAnotherAccountIsAUser(t *testing.T) {
	other := me() + 1000
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(other)}, nil)
	sd := statusOf(t, h.mustCall(request("status", false)))
	if sd.Caller.UID != other || sd.Caller.Account != "user" {
		t.Fatalf("caller = %+v; want user %d", sd.Caller, other)
	}
	wantCode(t, h.mustCall(request("rule create", false)), out.AdminRequired)
}

func TestAPeerWithoutCredentialsIsRefused(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent, PeerOf: func(net.Conn) (transport.Peer, error) {
		return transport.Peer{}, errors.New("no credentials")
	}}, nil)
	if resp, err := h.call(request("status", false)); err == nil {
		t.Fatalf("answered without credentials: %+v", resp)
	}
}

func TestUnknownMethodIsRefused(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	for _, c := range []string{"frobnicate", "rule frobnicate", "status now"} {
		resp := h.mustCall(request(c, false))
		wantCode(t, resp, out.CodeUsage)
		if resp.Command != "" {
			t.Fatalf("%q: the answer names command %q", c, resp.Command)
		}
	}
}

type countingCheck struct {
	described
	n   atomic.Int32
	yes bool
}

func (c *countingCheck) Confirm(context.Context, presence.Challenge) (presence.Kind, error) {
	c.n.Add(1)
	if c.yes {
		return presence.Polkit, nil
	}
	return presence.Polkit, presence.ErrRefused
}

func TestTierAboveReadIsRefused(t *testing.T) {
	cases := []struct {
		name    string
		command string
		uid     uint32
		agent   bool
		unknown bool // the look at the processes above did not finish
		check   *countingCheck
		want    out.Code
		checked int32
	}{
		{"change, user", "rule create", me() + 1000, false, false, nil, out.AdminRequired, 0},
		{"change, user agent", "rule create", me() + 1000, true, false, nil, out.AdminRequired, 0},
		{"change, admin", "rule create", 0, false, false, nil, out.TierMissing, 0},
		{"change, admin agent", "rule create", 0, true, false, nil, out.TierMissing, 0},
		{"change, admin unknown", "rule create", 0, false, true, nil, out.TierMissing, 0},
		{"change with confirm cases, admin", "rule remove", 0, false, false, nil, out.TierMissing, 0},
		{"person, user agent", "import", me() + 1000, true, false, &countingCheck{yes: true}, out.NeedsPerson, 0},
		{"person, admin agent", "request allow", 0, true, false, &countingCheck{yes: true}, out.NeedsPerson, 0},
		// Unknown is never a person: it is stopped like an agent, and no
		// person check is offered.
		{"person, user unknown", "import", me() + 1000, false, true, &countingCheck{yes: true}, out.NeedsPerson, 0},
		{"person, admin unknown", "request allow", 0, false, true, &countingCheck{yes: true}, out.NeedsPerson, 0},
		{"person, user", "import", me() + 1000, false, false, &countingCheck{yes: true}, out.AdminRequired, 0},
		{"person, admin, no check", "import", 0, false, false, nil, out.NeedsPerson, 0},
		{"person, admin, check says no", "import", 0, false, false, &countingCheck{}, out.NeedsPerson, 1},
		// A yes that cannot be recorded is not given: with no log, the
		// change is refused.
		{"person, admin, check says yes, no log", "import", 0, false, false, &countingCheck{yes: true}, out.LogFailed, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Config{Ancestors: noAgent, PeerOf: asUID(c.uid)}
			if c.unknown {
				cfg.Ancestors = lookUnfinished
			}
			if c.check != nil {
				cfg.Person = c.check
			}
			h := start(t, cfg, nil)
			resp := h.mustCall(request(c.command, c.agent))
			wantCode(t, resp, c.want)
			if resp.Command != c.command {
				t.Fatalf("command = %q", resp.Command)
			}
			if c.check != nil && c.check.n.Load() != c.checked {
				t.Fatalf("person check ran %d times; want %d", c.check.n.Load(), c.checked)
			}
		})
	}
}

// An agent stopped at person tier is told the command a person runs, and
// that the person runs it with the request's arguments.
func TestNeedsPersonNamesTheCommandWithItsArguments(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	req := request("import", true)
	req.Args = json.RawMessage(`{"file":"backup.json"}`)
	resp := h.mustCall(req)
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "`zoyya import`") || !strings.Contains(resp.Error.Hint, "same arguments") {
		t.Fatalf("hint %q; want the command and its arguments", resp.Error.Hint)
	}
}

func TestHandleRefusesAHandlerAboveRead(t *testing.T) {
	s, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	nop := func(context.Context, Call) (any, *out.Error) { return nil, nil }
	refused := 0
	for _, k := range tier.Keys() {
		tr, _ := tier.TierOf(k)
		err := s.Handle(k.Command(), nop)
		switch {
		case tr != tier.TierRead || len(tier.ConfirmsOf(k)) > 0:
			refused++
			if !errors.Is(err, ErrAboveRead) {
				t.Errorf("%s (%s): err = %v; want %v", k.Command(), tr, err, ErrAboveRead)
			}
			if s.handler(k) != nil {
				t.Errorf("%s: registered anyway", k.Command())
			}
		case k.Command() == "status":
			if err == nil {
				t.Error("a second status handler was taken")
			}
		case err != nil:
			t.Errorf("%s (read): %v", k.Command(), err)
		}
	}
	if refused == 0 {
		t.Fatal("no command above read tier was tried")
	}
	if err := s.Handle("frobnicate", nop); err == nil {
		t.Error("a command with no tier row was taken")
	}
	if err := s.Handle("doctor", nil); err == nil {
		t.Error("a nil handler was taken")
	}
}

func TestOversizedRequestIsRefused(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	big := `{"api":1,"id":"` + api.NewID() + `","command":"status","args":{"pad":"` + strings.Repeat("a", api.MaxRequestBytes) + `"}}` + "\n"
	resp := h.raw([]byte(big))
	wantCode(t, resp, out.CodeUsage)
	if !strings.Contains(resp.Error.Message, "larger than") {
		t.Fatalf("message %q", resp.Error.Message)
	}
}

func TestASlowClientIsCutOff(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent, Limits: Limits{RequestTimeout: 50 * time.Millisecond}}, nil)
	wantCode(t, h.raw(nil), out.ServiceTimeout)
}

func TestConcurrentClients(t *testing.T) {
	const n = 32
	// The clients are not root, so the places kept for root are not theirs:
	// size MaxConns from the same rootPlaces the server admits by.
	lim := Limits{MaxConnsPerAccount: n, MaxConns: n, RateBurst: n}
	lim.MaxConns += lim.rootPlaces()
	if free := lim.MaxConns - lim.rootPlaces(); free < n {
		t.Fatalf("%d places free to non-root clients, want %d", free, n)
	}
	h := start(t, Config{Ancestors: noAgent, Limits: lim}, nil)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			req := request("status", false)
			resp, err := h.call(req)
			switch {
			case err != nil:
				errs <- err
			case !resp.OK || resp.ID != req.ID:
				errs <- errors.New("a bad answer: " + resp.ID)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// blocking registers a read-tier handler for doctor that waits for release
// or for its context, and says on entered when it runs.
func blocking(entered chan<- struct{}, release <-chan struct{}) func(*Server) {
	return func(s *Server) {
		err := s.Handle("doctor", func(ctx context.Context, _ Call) (any, *out.Error) {
			entered <- struct{}{}
			select {
			case <-release:
				return map[string]string{"done": "yes"}, nil
			case <-ctx.Done():
				return nil, nil
			}
		})
		if err != nil {
			panic(err)
		}
	}
}

// inFlight sends a doctor request and waits until its handler runs. The
// answer arrives on the returned channel.
func (h *harness) inFlight(entered <-chan struct{}) <-chan api.Response {
	h.t.Helper()
	got := make(chan api.Response, 1)
	go func() {
		resp, err := h.call(request("doctor", false))
		if err != nil {
			resp = api.Response{Envelope: out.Envelope{Error: out.Errf(out.Cancelled, "", "%v", err)}}
		}
		got <- resp
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		h.t.Fatal("the handler did not start")
	}
	return got
}

func TestConnectionsOverTheAccountLimitAreRefused(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	h := start(t, Config{Ancestors: noAgent, Limits: Limits{MaxConnsPerAccount: 1}}, blocking(entered, release))
	first := h.inFlight(entered)
	wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
	close(release)
	wantCode(t, <-first, "")
	// The slot is free again once the first connection is closed.
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp := h.mustCall(request("status", false))
		if resp.OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot was not freed: %+v", resp.Error)
		}
		runtime.Gosched()
	}
}

// The cap on all open connections holds across accounts: here each
// connection is its own account, so the cap per account never bites.
func TestConnectionsOverTheTotalLimitAreRefused(t *testing.T) {
	var next atomic.Uint32
	eachItsOwnAccount := func(c net.Conn) (transport.Peer, error) {
		p, err := transport.PeerOf(c)
		p.UID = me() + 1000 + next.Add(1)
		return p, err
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	h := start(t, Config{Ancestors: noAgent, PeerOf: eachItsOwnAccount, Limits: Limits{MaxConns: 2}}, // 1 place for root
		blocking(entered, release))
	first := h.inFlight(entered)
	wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
	close(release)
	wantCode(t, <-first, "")
}

func TestRequestsOverTheRateAreRefused(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent, Limits: Limits{RatePerSecond: 0.001, RateBurst: 2}}, nil)
	wantCode(t, h.mustCall(request("status", false)), "")
	wantCode(t, h.mustCall(request("status", false)), "")
	wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
}

func TestShutdownWaitsForRequestsInFlight(t *testing.T) {
	base := runtime.NumGoroutine()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	h := start(t, Config{Ancestors: noAgent}, blocking(entered, release))
	got := h.inFlight(entered)
	h.cancel()
	// The socket is gone: nothing new gets in.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := h.dial()
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("the socket still answers after shutdown")
		}
		runtime.Gosched()
	}
	close(release)
	resp := <-got
	wantCode(t, resp, "")
	h.stop()
	noGoroutinesLeft(t, base)
}

func TestShutdownCancelsRequestsAfterTheGrace(t *testing.T) {
	base := runtime.NumGoroutine()
	entered := make(chan struct{}, 1)
	h := start(t, Config{Ancestors: noAgent, Limits: Limits{ShutdownGrace: 50 * time.Millisecond}}, blocking(entered, nil))
	got := h.inFlight(entered)
	h.stop()
	wantCode(t, <-got, out.Cancelled)
	noGoroutinesLeft(t, base)
}

func TestAHandlerPanicFailsOnlyThatRequest(t *testing.T) {
	var log lockedBuffer
	h := start(t, Config{Ancestors: noAgent, Log: log.logger()}, func(s *Server) {
		if err := s.Handle("doctor", func(context.Context, Call) (any, *out.Error) { panic("boom in the handler") }); err != nil {
			t.Fatal(err)
		}
	})
	wantCode(t, h.mustCall(request("doctor", false)), out.ServiceDenied)
	wantCode(t, h.mustCall(request("status", false)), "")
	h.stop()
	log.wantPanic(t, "boom in the handler")
}

func TestNewRefusesANegativeLimit(t *testing.T) {
	for _, l := range []Limits{{MaxConns: -1}, {RequestTimeout: -1}, {RatePerSecond: -1}, {ShutdownGrace: -1}} {
		if _, err := New(Config{Limits: l}); err == nil {
			t.Errorf("%+v accepted", l)
		}
	}
}

type deadlineCheck struct {
	described
	deadline chan time.Time
}

func (c deadlineCheck) Confirm(ctx context.Context, _ presence.Challenge) (presence.Kind, error) {
	dl, _ := ctx.Deadline() // zero when there is none
	c.deadline <- dl
	return presence.Polkit, presence.ErrRefused
}

// A person has 60 seconds to answer; the check cannot hold a connection
// longer.
func TestThePersonCheckHasA60SecondDeadline(t *testing.T) {
	check := deadlineCheck{deadline: make(chan time.Time, 1)}
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0), Person: check}, nil)
	before := time.Now()
	wantCode(t, h.mustCall(request("import", false)), out.NeedsPerson)
	dl := <-check.deadline
	if dl.IsZero() || dl.Before(before.Add(59*time.Second)) || dl.After(time.Now().Add(60*time.Second)) {
		t.Fatalf("deadline %v; want 60 seconds after the request", dl)
	}
}

type panicky struct{}

func (panicky) MarshalJSON() ([]byte, error) { panic("boom in MarshalJSON") }

// A panic outside the handler (here in writing the answer) closes that
// connection only; zoyyad keeps serving.
func TestAPanicOutsideTheHandlerFailsOnlyThatConnection(t *testing.T) {
	var log lockedBuffer
	h := start(t, Config{Ancestors: noAgent, Log: log.logger()}, func(s *Server) {
		if err := s.Handle("doctor", func(context.Context, Call) (any, *out.Error) { return panicky{}, nil }); err != nil {
			t.Fatal(err)
		}
	})
	if resp, err := h.call(request("doctor", false)); err == nil && resp.OK {
		t.Fatalf("a panicking answer was sent: %+v", resp)
	}
	wantCode(t, h.mustCall(request("status", false)), "")
	h.stop()
	log.wantPanic(t, "boom in MarshalJSON")
}

// lockedBuffer is a log target the server's goroutines may write to.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

// wantPanic checks the log holds the panic's value and a stack.
func (l *lockedBuffer) wantPanic(t *testing.T, value string) {
	t.Helper()
	l.mu.Lock()
	s := l.b.String()
	l.mu.Unlock()
	if !strings.Contains(s, "recovered from a panic") || !strings.Contains(s, value) || !strings.Contains(s, "goroutine") {
		t.Fatalf("the panic was not logged with its value and stack:\n%s", s)
	}
}

// noGoroutinesLeft waits until the goroutines started since base are gone.
func noGoroutinesLeft(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines left, %d before:\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
		}
		runtime.Gosched()
	}
}

// One person's subordinate uids reach zoyyad as many uids; they count as
// the one account that owns the range.
func TestUIDsOfOneSubordinateRangeShareTheAccountLimit(t *testing.T) {
	dir := t.TempDir()
	passwd, subuid := filepath.Join(dir, "passwd"), filepath.Join(dir, "subuid")
	if err := os.WriteFile(passwd, []byte("someone:x:1000:1000::/home/someone:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subuid, []byte("someone:200000:65536\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var next atomic.Uint32
	eachASubordinateUID := func(c net.Conn) (transport.Peer, error) {
		p, err := transport.PeerOf(c)
		p.UID = 200000 + next.Add(1)
		return p, err
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	h := start(t, Config{Ancestors: noAgent, PeerOf: eachASubordinateUID, Limits: Limits{MaxConnsPerAccount: 2}},
		func(s *Server) {
			blocking(entered, release)(s)
			s.accounts = account.NewTable(passwd, subuid)
		})
	first, second := h.inFlight(entered), h.inFlight(entered)
	wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
	close(release)
	wantCode(t, <-first, "")
	wantCode(t, <-second, "")
}

// Accounts that fill every place open to them leave root its own places.
func TestRootIsAdmittedWhenOtherAccountsFillTheRest(t *testing.T) {
	var next atomic.Uint32
	var asRoot atomic.Bool
	peers := func(c net.Conn) (transport.Peer, error) {
		p, err := transport.PeerOf(c)
		p.UID = me() + 1000 + next.Add(1)
		if asRoot.Load() {
			p.UID = 0
		}
		return p, err
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	h := start(t, Config{Ancestors: noAgent, PeerOf: peers, Limits: Limits{MaxConns: 16, MaxConnsPerAccount: 2}},
		blocking(entered, release))
	var held []<-chan api.Response
	for range 14 { // 16 places, 2 of them root's
		held = append(held, h.inFlight(entered))
	}
	wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
	asRoot.Store(true)
	wantCode(t, h.mustCall(request("status", false)), "")
	close(release)
	for _, got := range held {
		wantCode(t, <-got, "")
	}
}

// Root keeps a place at every allowed MaxConns, also below 8.
func TestRootKeepsAPlaceAtSmallLimits(t *testing.T) {
	for _, n := range []int{2, 7, 8} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			var next atomic.Uint32
			var asRoot atomic.Bool
			peers := func(c net.Conn) (transport.Peer, error) {
				p, err := transport.PeerOf(c)
				p.UID = me() + 1000 + next.Add(1)
				if asRoot.Load() {
					p.UID = 0
				}
				return p, err
			}
			entered, release := make(chan struct{}, 1), make(chan struct{})
			h := start(t, Config{Ancestors: noAgent, PeerOf: peers, Limits: Limits{MaxConns: n, MaxConnsPerAccount: 1}},
				blocking(entered, release))
			var held []<-chan api.Response
			for range n - 1 {
				held = append(held, h.inFlight(entered))
			}
			wantCode(t, h.mustCall(request("status", false)), out.ServiceDenied)
			asRoot.Store(true)
			wantCode(t, h.mustCall(request("status", false)), "")
			close(release)
			for _, got := range held {
				wantCode(t, <-got, "")
			}
		})
	}
}

// A MaxConns of 1 would leave root no place of its own, so New refuses it.
func TestNewRefusesMaxConnsOne(t *testing.T) {
	_, err := New(Config{Ancestors: noAgent, Limits: Limits{MaxConns: 1}})
	if err == nil || !strings.Contains(err.Error(), "MaxConns must be 2 or more") {
		t.Fatalf("New with MaxConns 1: %v, want the MaxConns error", err)
	}
}

// A sensor whose programs do not run is down, in every mode: status says
// the service is degraded, not running.
func TestSensorProgramsDownMakeTheServiceDegraded(t *testing.T) {
	for _, tc := range []struct {
		status sensor.Status
		want   string
	}{
		{sensor.Fail, "degraded"},
		{sensor.OK, "running"},
	} {
		h := start(t, Config{Ancestors: noAgent, Sensor: &sensor.Fake{Found: []sensor.Check{
			{Name: sensor.ProgramsCheckName, Status: tc.status, Message: "x"},
		}}}, nil)
		if sd := statusOf(t, h.mustCall(request("status", false))); sd.Service != tc.want {
			t.Errorf("programs status %d: service %q, want %q", tc.status, sd.Service, tc.want)
		}
	}
}

// The limits zoyyad holds a caller to by default are the ones `zoyya schema`
// states.
func TestDefaultLimitsAreTheStatedOnes(t *testing.T) {
	l, err := Limits{}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if l.MaxConnsPerAccount != api.ConnsPerAccount || l.RateBurst != api.RateBurst || l.RatePerSecond != api.RatePerSecond {
		t.Fatalf("limits %+v; want %d connections, burst %d, %d a second", l, api.ConnsPerAccount, api.RateBurst, api.RatePerSecond)
	}
}
