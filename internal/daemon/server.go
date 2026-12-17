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
// state are known; the daemon judges and applies it in one critical section,
// writes the audit row before the change, and refuses a change it cannot
// record. A call that loosens needs the person check, which nothing
// provides yet, so it answers NEEDS_PERSON with the command a person runs.
// Every other tier above read is refused until it is checked.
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

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// Config is what the server needs from around it.
type Config struct {
	Version string
	// AgentOf names the AI agent among the processes above pid, or "". nil:
	// no look at the process tree runs, and every caller counts as an agent,
	// because the mark only ever tightens.
	AgentOf func(pid int32) string
	// Person is the person check of the person tier. nil: there is none, and
	// every person-tier request gets NEEDS_PERSON.
	Person PersonCheck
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
}

// Limits bound the work callers can cause. A zero field takes the default
// named beside it; a negative one is refused by New.
type Limits struct {
	MaxConns           int           // open connections in all: 64
	MaxConnsPerAccount int           // open connections of one account: 8
	RequestTimeout     time.Duration // to send the request after connecting: 10s
	HandlerTimeout     time.Duration // for the handler to answer: 10s
	WriteTimeout       time.Duration // to take the answer: 10s
	ShutdownGrace      time.Duration // for requests in flight at shutdown: 5s
	RatePerSecond      float64       // requests of one account per second: 20
	RateBurst          int           // requests of one account at once: 40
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
	def(&l.MaxConnsPerAccount, 8)
	def(&l.RateBurst, 40)
	defDur(&l.RequestTimeout, 10*time.Second)
	defDur(&l.HandlerTimeout, 10*time.Second)
	defDur(&l.WriteTimeout, 10*time.Second)
	defDur(&l.ShutdownGrace, 5*time.Second)
	if l.RatePerSecond == 0 {
		l.RatePerSecond = 20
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

	mu       sync.Mutex
	handlers map[tier.Key]Handler
	changes  map[tier.Key]change
	conns    int
	perUID   map[uint32]int
	buckets  map[uint32]*bucket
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
	s := &Server{cfg: cfg, lim: lim, handlers: map[tier.Key]Handler{}, changes: map[tier.Key]change{},
		perUID: map[uint32]int{}, buckets: map[uint32]*bucket{}}
	if err := s.Handle("status", s.status); err != nil {
		return nil, err
	}
	if cfg.Store != nil {
		for command, h := range map[string]Handler{
			"config show": s.configShow, "config get": s.configGet, "doctor": s.doctor,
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
		}
	}
	if cfg.Audit != nil || cfg.LogProblem != nil {
		if err := s.Handle("audit list", s.auditList); err != nil {
			return nil, err
		}
		if err := s.Handle("audit check", s.auditCheck); err != nil {
			return nil, err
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
		if !s.admit(peer.UID) {
			s.refuseBusy(conn)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.release(peer.UID)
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
	command, data, oe := s.dispatch(ctx, peer, req)
	s.reply(conn, req, command, data, oe, start)
}

// dispatch checks a request and runs its handler. command is the command the
// answer names: empty when the request names no command of zoyyad.
func (s *Server) dispatch(ctx context.Context, peer transport.Peer, req api.Request) (command string, data any, oe *out.Error) {
	if !s.allow(peer.UID, time.Now()) {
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
		n, oe := s.evaluate(ctx, ch.eval, call)
		s.writeMu.Unlock()
		if oe != nil {
			return req.Command, nil, oe
		}
		need, t, h = &n, max(t, n.Tier), ch.handle
		if req.DryRun {
			// A dry run is never blocked and never reaches the handler: it
			// says what the real run would do and what it would need.
			return req.Command, Reply{Data: n.Preview, WouldNeed: wouldNeed(k, t, id)}, nil
		}
	}
	// The writer's lock is not held here: a person may take up to a minute.
	if oe := s.authorise(ctx, k, t, id, req, need); oe != nil {
		return req.Command, nil, oe
	}
	if isChange {
		// One writer at a time, from the second judgement of the call to its
		// write. The call is judged again because the state may have moved
		// since the first one. A change that now needs more than it was
		// given, or that a person confirmed against a state that is gone, is
		// refused: the person said yes to another change.
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		n, oe := s.evaluate(ctx, ch.eval, call)
		if oe != nil {
			return req.Command, nil, oe
		}
		if n.Tier > t || (t == tier.TierPerson && n.State != need.State) {
			return req.Command, nil, out.Errf(out.RuleChanged, "run it again",
				"the state changed while %s waited for its approval; nothing was changed", req.Command)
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
func wouldNeed(k tier.Key, t tier.Tier, id Identity) []string {
	var need []string
	if tier.AdminOf(k) && !id.Admin {
		need = append(need, "admin rights")
	}
	if t == tier.TierPerson {
		need = append(need, "a person's yes at the person check")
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

func (s *Server) admit(uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns >= s.lim.MaxConns || s.perUID[uid] >= s.lim.MaxConnsPerAccount {
		return false
	}
	s.conns++
	s.perUID[uid]++
	return true
}

func (s *Server) release(uid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.perUID[uid]--; s.perUID[uid] <= 0 {
		delete(s.perUID, uid)
	}
}

// bucket is a token bucket of one account's requests.
type bucket struct {
	tokens float64
	last   time.Time
}

// allow takes one request from uid's bucket, or says it is empty.
func (s *Server) allow(uid uint32, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[uid]
	if b == nil {
		b = &bucket{tokens: float64(s.lim.RateBurst), last: now}
		s.buckets[uid] = b
	}
	b.tokens = min(float64(s.lim.RateBurst), b.tokens+now.Sub(b.last).Seconds()*s.lim.RatePerSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
