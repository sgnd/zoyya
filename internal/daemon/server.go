// Package daemon is the core of zoyyad: it serves the local socket, reads
// who calls, checks the tier of each command and runs its handler.
//
// The daemon enforces every tier; a client's own check is a convenience.
// Identity comes from the kernel (internal/daemon/transport), never from a
// message. A caller may mark itself an agent; it can never say it is a
// person or an admin.
//
// A plain handler (Handle) is read tier. A change command (HandleChange) has
// an evaluator that says what each call needs once its arguments and the
// state are known: its base tier, or a tier one of its rows in internal/tier
// names, and for a person-tier call the state the person confirms against.
// The daemon judges the call again and applies it in one critical section,
// writes the audit row before the change, and refuses a change it cannot
// record. A call that loosens needs the person check (internal/presence):
// an agent or an unknown caller never gets it, and with no check wired every
// such call answers NEEDS_PERSON with the command a person runs. A yes is
// bound to the request's id and the digest of its command and canonical
// arguments, is good for 60 seconds and is taken once; every answer of the
// person tier, yes or no, is written to the audit. Every other tier above
// read is refused until it is checked.
//
// The reads of connections (connection.go) and of the audit (audit.go) give
// a caller the rows of its own account unless it runs as root, and a caller
// that may be an AI agent none while agent-read is off. Each read by such a
// caller is an audit row, folded per ten minutes for each account (reads.go).
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/geo"
	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
	"github.com/sgnd/zoyya/internal/wayin"
)

// Config is what the server needs from around it.
type Config struct {
	Version string
	// Ancestors looks at the processes above pid, pid included, for an AI
	// agent, as caller.AncestorAgent does: it names the agent it found, and
	// done says the look reached the first process of the system. nil: no
	// look runs, and every caller is unknown, which is never a person.
	Ancestors func(pid int32) (agent string, done bool)
	// WayIn tells how the session of process pid reaches this machine
	// (wayin.Find), for the guard of the strict modes. nil: it is not known,
	// and a change into a strict mode says so in a warning.
	WayIn func(ctx context.Context, pid int32) wayin.Way
	// Person is the person check of the person tier. nil: there is none, and
	// every person-tier request gets NEEDS_PERSON.
	Person presence.Checker
	// PeerOf reads the caller's identity from the kernel. nil means
	// transport.PeerOf. A connection whose identity cannot be read is closed.
	PeerOf func(net.Conn) (transport.Peer, error)
	// Log takes the daemon's own events (never request contents). nil means
	// slog.Default().
	Log *slog.Logger
	// Store is the config store. nil: `config show` is not served.
	Store config.Source
	// Audit is the log. With Audit nil and LogProblem set, the log was meant
	// to be there and did not open: `audit list` and `audit check` answer
	// AUDIT_INVALID (the chain does not check) or LOG_FAILED, and `status`
	// names the problem. With both nil they are not served.
	Audit      *store.Store
	LogProblem error
	// Paths are the config and state folders `doctor` looks at, and Owner the
	// account besides root that may own them (the account of the test; zoyyad
	// leaves it 0).
	Paths  config.Paths
	Owner  uint32
	Limits Limits
	// Sensor is the platform's sensor, whose findings `doctor` lists. nil:
	// this platform has none yet.
	Sensor sensor.Sensor
	// Lookups confirm the host names of connections; `doctor` counts what
	// they did. nil: no name is looked up.
	Lookups *names.Pool
	// Countries is the country database that `connection list --group
	// country` reads. nil: every address is in the country "unknown", and
	// `doctor` says why: CountriesProblem when the file did not open, or
	// that it is not installed when that is nil too.
	Countries        *geo.DB
	CountriesProblem error
	// Stop ends the serving of zoyyad once a person confirmed `service
	// stop` and its audit row is written: zoyyad then exits with status 0,
	// which the service manager does not restart. nil: `service stop` is
	// not served.
	Stop func()
	// Self is the path of zoyyad's own program, whose connections
	// `connection list --hide-self` leaves out. "": none are left out.
	Self string
	// ProgramPath is the path the sensor shows for a program name or path,
	// "" when no program is there (SecureProgramPath on Linux). With it,
	// rule create and rule edit refuse a program that would match nothing,
	// and doctor names the rules that do. nil: no such check.
	ProgramPath func(string) string
	// Fetch reads a managed policy from its place. nil: managed.Fetcher
	// with the policy folder below Paths.Dir.
	Fetch managed.FetchFunc
}

// Limits bound the work callers can cause. A zero field takes the default
// named beside it; a negative one, or a MaxConns of 1, is refused by New.
type Limits struct {
	MaxConns           int           // open connections in all: 64
	MaxConnsPerAccount int           // open connections of one account: api.ConnsPerAccount
	RequestTimeout     time.Duration // to send the request after connecting: 10s
	HandlerTimeout     time.Duration // for the handler to answer: 10s
	WriteTimeout       time.Duration // to take the answer: 10s
	ShutdownGrace      time.Duration // for requests in flight at shutdown: 5s
	RatePerSecond      float64       // requests of one account per second: api.RatePerSecond
	RateBurst          int           // requests of one account at once: api.RateBurst
}

func (l Limits) withDefaults() (Limits, error) {
	if l.MaxConns < 0 || l.MaxConnsPerAccount < 0 || l.RequestTimeout < 0 || l.HandlerTimeout < 0 ||
		l.WriteTimeout < 0 || l.ShutdownGrace < 0 || l.RatePerSecond < 0 || l.RateBurst < 0 {
		return Limits{}, errors.New("a limit is negative")
	}
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	defDur := func(v *time.Duration, d time.Duration) {
		if *v == 0 {
			*v = d
		}
	}
	def(&l.MaxConns, 64)
	def(&l.MaxConnsPerAccount, api.ConnsPerAccount)
	def(&l.RateBurst, api.RateBurst)
	defDur(&l.RequestTimeout, 10*time.Second)
	defDur(&l.HandlerTimeout, 10*time.Second)
	defDur(&l.WriteTimeout, 10*time.Second)
	defDur(&l.ShutdownGrace, 5*time.Second)
	if l.MaxConns < 2 {
		return Limits{}, errors.New("MaxConns must be 2 or more: one place is kept for root")
	}
	if l.RatePerSecond == 0 {
		l.RatePerSecond = api.RatePerSecond
	}
	return l, nil
}

// Listener is where the server takes connections from.
type Listener interface {
	Accept() (net.Conn, error)
	Close() error
}

// Server answers requests on the local socket.
type Server struct {
	cfg     Config
	lim     Limits
	serving atomic.Bool

	// writeMu makes the daemon the one writer: a change command is judged
	// again and applied in one critical section, so the state it was judged
	// against is the state it writes to. It is not held during the person
	// check.
	writeMu sync.Mutex

	// started names this run of zoyyad: the state a person confirms
	// `service stop` and `service uninstall` against.
	started string

	// approvals holds the yeses of the person check until their call
	// takes them; clock is their clock, nil: time.Now (a test moves it).
	approvals  approvals
	refusals   refusals
	reads      reads
	heavyReads reads // window heavyReadWindow: see store.ReadHeavy
	clock      func() time.Time

	mu       sync.Mutex
	handlers map[tier.Key]Handler
	changes  map[tier.Key]change
	conns    int
	accounts *account.Table // whom the limits count each uid against
	perAcct  map[account.ID]int
	buckets  map[account.ID]*bucket
}

// New makes a server with the built-in handlers registered.
func New(cfg Config) (*Server, error) {
	lim, err := cfg.Limits.withDefaults()
	if err != nil {
		return nil, err
	}
	if cfg.PeerOf == nil {
		cfg.PeerOf = transport.PeerOf
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	s := &Server{cfg: cfg, lim: lim, heavyReads: reads{window: heavyReadWindow}, handlers: map[tier.Key]Handler{}, changes: map[tier.Key]change{},
		accounts: account.System(), perAcct: map[account.ID]int{}, buckets: map[account.ID]*bucket{},
		started: fmt.Sprintf("zoyyad pid %d started %s", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))}
	if err := s.Handle("status", s.status); err != nil {
		return nil, err
	}
	if cfg.Store != nil {
		for command, h := range map[string]Handler{
			"config show": s.configShow, "config get": s.configGet, "doctor": s.doctor,
			"rule list": s.ruleList, "rule show": s.ruleShow, "rule check": s.ruleCheck,
		} {
			if err := s.Handle(command, h); err != nil {
				return nil, err
			}
		}
		// Only a store that can write has `config set`.
		if _, ok := cfg.Store.(ConfigWriter); ok {
			if err := s.HandleChange("config set", s.configSetNeed, s.configSet); err != nil {
				return nil, err
			}
			for command, ev := range map[string]Evaluator{
				"rule create": s.ruleCreateNeed, "rule edit": s.ruleEditNeed, "rule remove": s.ruleRemoveNeed,
				"import": s.importNeed,
			} {
				if err := s.HandleChange(command, ev, s.ruleWrite); err != nil {
					return nil, err
				}
			}
		}
	}
	if cfg.Paths.State != "" {
		for command, h := range map[string]Handler{
			"service management show": s.managementShow, "service management status": s.managementStatus,
			"service management check": s.managementCheck,
		} {
			if err := s.Handle(command, h); err != nil {
				return nil, err
			}
		}
		for command, c := range map[string]change{
			"service management add":    {s.managementAddNeed, s.managementAdd},
			"service management remove": {s.managementRemoveNeed, s.managementRemove},
			"service management update": {s.managementUpdateNeed, s.managementUpdate},
		} {
			if err := s.HandleChange(command, c.eval, c.handle); err != nil {
				return nil, err
			}
		}
	}
	if err := s.HandleChange("service uninstall", s.serviceUninstallNeed, s.serviceUninstall); err != nil {
		return nil, err
	}
	if cfg.Stop != nil {
		if err := s.HandleChange("service stop", s.serviceStopNeed, s.serviceStop); err != nil {
			return nil, err
		}
	}
	if cfg.Audit != nil || cfg.LogProblem != nil {
		for command, h := range map[string]Handler{
			"audit list": s.auditList, "audit check": s.auditCheck,
			"connection list": s.connectionList, "connection show": s.connectionShow,
			"connection traffic list": s.connectionTraffic,
		} {
			if err := s.Handle(command, h); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// past is a deadline that has passed: it ends a blocked read at once.
var past = time.Unix(1, 0)

// Serve takes connections from ln until ctx ends, then closes ln, gives the
// requests in flight ShutdownGrace to finish, cancels the rest and returns
// when every connection is closed. It returns nil after a shutdown through
// ctx, or the error that stopped Accept.
func (s *Server) Serve(ctx context.Context, ln Listener) error {
	if !s.serving.CompareAndSwap(false, true) {
		return errors.New("the server is already serving")
	}
	// Handlers outlive ctx by the grace period, then end with hctx.
	hctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	var wg sync.WaitGroup
	var acceptErr error
	backoff := time.Duration(0)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, net.ErrClosed) {
				acceptErr = fmt.Errorf("accepting a connection: %w", err)
				break
			}
			// Out of file descriptors and the like: wait, then try again.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			if !sleep(ctx, backoff) {
				break
			}
			continue
		}
		backoff = 0
		peer, err := s.cfg.PeerOf(conn)
		if err != nil {
			_ = conn.Close()
			continue
		}
		acct := s.accounts.Of(peer.UID, time.Now())
		if !s.admit(acct) {
			s.refuseBusy(conn)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.release(acct)
			defer s.recoverConn(conn)
			s.serveConn(hctx, conn, peer)
		}()
	}
	_ = ln.Close()

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	grace := time.NewTimer(s.lim.ShutdownGrace)
	defer grace.Stop()
	select {
	case <-done:
	case <-grace.C:
		cancel()
		<-done
	}
	// No request runs now: the counts of agent reads that wait for a row
	// are written before the log closes.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), s.lim.HandlerTimeout)
	defer wcancel()
	s.recordWaitingReads(wctx)
	return acceptErr
}

// sleep waits d, or less when ctx ends first; it reports whether ctx is
// still live.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// serveConn reads one request, answers it and closes the connection.
func (s *Server) serveConn(ctx context.Context, conn net.Conn, peer transport.Peer) {
	defer conn.Close()
	// At the end of the grace period a read that still waits ends at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(past) })
	defer stop()

	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(s.lim.RequestTimeout))
	req, err := api.ReadRequest(conn)
	if err != nil {
		var oe *out.Error
		switch {
		case errors.As(err, &oe):
		case ctx.Err() != nil:
			oe = stopping()
		case errors.Is(err, os.ErrDeadlineExceeded):
			oe = out.Errf(out.ServiceTimeout, "send the whole request at once, then run it again",
				"no request arrived within %s", s.lim.RequestTimeout)
		default:
			return // the caller is gone
		}
		s.reply(conn, api.Request{}, "", nil, oe, start)
		return
	}
	ex := exchange{accepted: start}
	if req.Caller.Prompt {
		ex.prompt = func(p presence.Prompt) error { return s.prompt(conn, req, p) }
	}
	command, data, oe := s.dispatch(ctx, peer, req, ex)
	s.reply(conn, req, command, data, oe, start)
}

// prompt writes a prompt line for the typed answer of the person check: the
// change in the daemon's words and the code to type. The answer is read
// from the caller's terminal, never from this connection.
func (s *Server) prompt(conn net.Conn, req api.Request, p presence.Prompt) error {
	_ = conn.SetWriteDeadline(time.Now().Add(s.lim.WriteTimeout))
	return api.WriteResponse(conn, api.Response{ID: req.ID, Prompt: &api.Prompt{Text: p.Text, Code: p.Code},
		Envelope: out.Envelope{Command: req.Command, Meta: out.Meta{Version: s.cfg.Version}}})
}

// dispatch checks a request and runs its handler. command is the command the
// answer names: empty when the request names no command of zoyyad.
func (s *Server) dispatch(ctx context.Context, peer transport.Peer, req api.Request, ex exchange) (command string, data any, oe *out.Error) {
	if now := time.Now(); !s.allow(s.accounts.Of(peer.UID, now), now) {
		return "", nil, out.Errf(out.ServiceDenied, "wait a few seconds, then run it again",
			"too many requests from this account")
	}
	k, ok := tier.KeyOf(req.Command)
	if !ok {
		// The api package let only lower-case words through, so echoing is safe.
		return "", nil, out.Usage("%q is not a command of zoyyad", req.Command)
	}
	t, _ := tier.TierOf(k)
	id := s.identify(peer, req.Caller)
	call := Call{Identity: id, Request: req}
	h := s.handler(k)
	var need *Need
	ch, isChange := s.change(k)
	if isChange {
		s.writeMu.Lock()
		n, oe := s.judge(ctx, k, ch.eval, call)
		s.writeMu.Unlock()
		if oe != nil {
			return req.Command, nil, oe
		}
		need, t, h = &n, max(t, n.Tier), ch.handle
		// zoyyad sees no terminal of its caller, so a flag alone does not show
		// that a person said yes: a protected or dangerous change takes the
		// person check, as a person-tier change does, after its flag.
		if t == tier.TierProtected || t == tier.TierDangerous {
			t = tier.TierPerson
		}
		if req.DryRun {
			// A dry run is never blocked and never reaches the handler: it
			// says what the real run would do and what it would need.
			return req.Command, Reply{Data: n.Preview, WouldNeed: wouldNeed(k, t, n.Yes, id)}, nil
		}
	}
	// The writer's lock is not held here: a person may take up to a minute.
	if oe := s.authorise(ctx, k, t, id, req, need, ex); oe != nil {
		return req.Command, nil, oe
	}
	// authorise passes a person-tier call only on a person's yes, which it
	// keeps for this request: the call takes it, bound to the same command
	// and arguments, within its 60 seconds.
	if t == tier.TierPerson && !s.approvals.take(req.ID, requestDigest(req), s.now()) {
		return req.Command, nil, out.Errf(out.NeedsPerson, "run it again and confirm it; no flag lifts this stop",
			"the person's yes for %s is not there, is for another change, or is older than 60 seconds; nothing was changed", req.Command)
	}
	call.Confirmed = t == tier.TierPerson
	if isChange {
		// One writer at a time, from the second judgement of the call to its
		// write. The call is judged again because the state may have moved
		// since the first one. A change that now needs more than it was
		// given, or that a person confirmed against a state that is gone, is
		// refused: the person said yes to another change.
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		n, oe := s.judge(ctx, k, ch.eval, call)
		if oe != nil {
			return req.Command, nil, oe
		}
		if n.Tier > t || (t == tier.TierPerson && n.State != need.State) {
			return req.Command, nil, out.Errf(out.RuleChanged, "run it again",
				"the state changed while %s waited for its approval; nothing was changed", req.Command)
		}
		// The flag is asked for again: the state may now need --yes where
		// the first judgement did not, and a person's yes does not stand in
		// for it.
		if n.Yes != 0 {
			if oe := approved(k, n.Yes, req, n.Command); oe != nil {
				return req.Command, nil, oe
			}
		}
		call.Plan = n.Plan
	}
	if h == nil {
		return req.Command, nil, out.Errf(out.NotBuilt, "",
			"%s is not built into zoyyad yet", req.Command)
	}
	hctx, cancel := context.WithTimeout(ctx, s.lim.HandlerTimeout)
	defer cancel()
	data, oe = s.run(hctx, h, call)
	return req.Command, data, oe
}

// judge runs the evaluator of a change command with key k and checks what
// it says against the tier table: the tier of the call is the command's base
// tier or one its confirm rows name, and a person-tier call names the state
// the person confirms, so a move of that state is seen. Anything else is a
// bug in the evaluator, and the call does not run.
func (s *Server) judge(ctx context.Context, k tier.Key, ev Evaluator, c Call) (Need, *out.Error) {
	n, oe := s.evaluate(ctx, ev, c)
	if oe != nil {
		return Need{}, oe
	}
	base, _ := tier.TierOf(k)
	known := n.Tier == base
	for _, cf := range tier.ConfirmsOf(k) {
		known = known || n.Tier == cf.Tier
	}
	var why string
	switch {
	case !known:
		why = fmt.Sprintf("it was judged %s tier, which its row in the tier table does not name", n.Tier)
	case n.Tier == tier.TierPerson && n.State == "":
		why = "it was judged person tier with no state for the person to confirm against"
	default:
		return n, nil
	}
	s.cfg.Log.Error("zoyyad refused a change its evaluator judged wrong", "command", c.Request.Command, "why", why)
	return Need{}, out.Errf(out.TierMissing, "this is a bug in Zoyya: report it, no flag lifts this stop",
		"%s does not run: %s", c.Request.Command, why)
}

// evaluate runs the evaluator of a change command. A panic in it fails that
// request with an answer, as one in a handler does.
func (s *Server) evaluate(ctx context.Context, ev Evaluator, c Call) (n Need, oe *out.Error) {
	ctx, cancel := context.WithTimeout(ctx, s.lim.HandlerTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			s.logPanic(r)
			n, oe = Need{}, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`",
				"zoyyad failed this request")
		}
	}()
	return ev(ctx, c)
}

// wouldNeed lists the approvals the real run of a command at tier t needs
// from this caller.
func wouldNeed(k tier.Key, t, yes tier.Tier, id Identity) []string {
	var need []string
	if tier.AdminOf(k) && !id.Admin {
		need = append(need, "admin rights")
	}
	// A caller that may be an AI agent is told only of the person: no flag
	// is read from it (see authorise).
	if !mayAskPerson(id.Caller) {
		yes = 0
	}
	if t == tier.TierPerson {
		need = append(need, "a person's yes at the person check")
	}
	if yes == 0 && t != tier.TierPerson {
		yes = t
	}
	if cf, ok := confirmOf(k, yes); ok && yes != tier.TierPerson {
		need = append(need, cf.Flag+" ("+cf.When+")")
	}
	return need
}

// recoverConn is deferred at the top of each connection: a panic anywhere
// in it (identity, the person check, writing the answer) is logged and
// closes that connection only.
func (s *Server) recoverConn(conn net.Conn) {
	if r := recover(); r != nil {
		s.logPanic(r)
		_ = conn.Close()
	}
}

// logPanic logs a recovered panic with its stack.
func (s *Server) logPanic(r any) {
	s.cfg.Log.Error("zoyyad recovered from a panic", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
}

// run calls h. A panic in a handler fails that request with an answer, not
// the daemon.
func (s *Server) run(ctx context.Context, h Handler, c Call) (data any, oe *out.Error) {
	defer func() {
		if r := recover(); r != nil {
			s.logPanic(r)
			data, oe = nil, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`",
				"zoyyad failed this request")
		}
	}()
	data, oe = h(ctx, c)
	if oe == nil && ctx.Err() != nil {
		data, oe = nil, ctxError(ctx)
	}
	return data, oe
}

func ctxError(ctx context.Context) *out.Error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out.Errf(out.ServiceTimeout, "", "zoyyad did not answer in time")
	}
	return stopping()
}

func stopping() *out.Error {
	return out.Errf(out.Cancelled, "run it again when zoyyad is back", "zoyyad is stopping")
}

func (s *Server) reply(conn net.Conn, req api.Request, command string, data any, oe *out.Error, start time.Time) {
	resp := api.Response{ID: req.ID, Envelope: out.Envelope{
		OK:      oe == nil,
		Command: command,
		Error:   oe,
		Meta:    out.Meta{Version: s.cfg.Version, DurationMS: time.Since(start).Milliseconds()},
	}}
	if r, ok := data.(Reply); ok {
		data, resp.Meta.WouldNeed, resp.Meta.Warnings = r.Data, r.WouldNeed, r.Warnings
	}
	if oe == nil {
		resp.Data = data
	}
	_ = conn.SetWriteDeadline(time.Now().Add(s.lim.WriteTimeout))
	_ = api.WriteResponse(conn, resp) // a caller that left gets nothing
}

// refuseBusy answers a connection over the limits and closes it, without
// reading its request and without waiting long on it.
func (s *Server) refuseBusy(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_ = api.WriteResponse(conn, api.Response{Envelope: out.Envelope{
		Error: out.Errf(out.ServiceDenied, "wait a few seconds, then run it again",
			"zoyyad has too many open connections"),
		Meta: out.Meta{Version: s.cfg.Version},
	}})
}

// rootPlaces is how many of all open connections only root may take, so
// root can still reach zoyyad when other accounts fill the rest. It is at
// least 1: New refuses a MaxConns below 2.
func (l Limits) rootPlaces() int { return max(1, min(l.MaxConnsPerAccount, l.MaxConns/8)) }

func (s *Server) admit(a account.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := s.lim.MaxConns
	if a != 0 {
		limit -= s.lim.rootPlaces()
	}
	if s.conns >= limit || s.perAcct[a] >= s.lim.MaxConnsPerAccount {
		return false
	}
	s.conns++
	s.perAcct[a]++
	return true
}

func (s *Server) release(a account.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.perAcct[a]--; s.perAcct[a] <= 0 {
		delete(s.perAcct, a)
	}
}

// bucket is a token bucket of one account's requests.
type bucket struct {
	tokens float64
	last   time.Time
}

// allow takes one request from the account's bucket, or says it is empty.
func (s *Server) allow(a account.ID, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[a]
	if b == nil {
		b = &bucket{tokens: float64(s.lim.RateBurst), last: now}
		s.buckets[a] = b
	}
	b.tokens = min(float64(s.lim.RateBurst), b.tokens+now.Sub(b.last).Seconds()*s.lim.RatePerSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
