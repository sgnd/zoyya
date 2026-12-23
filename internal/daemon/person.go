package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/store"
)

// exchange is what the person check needs of the connection a call came
// on: when zoyyad accepted it, and how to show the person a prompt on it.
type exchange struct {
	accepted time.Time
	// prompt writes a prompt line to the caller. nil: the caller did not
	// say it can show one, and no typed answer is asked.
	prompt func(presence.Prompt) error
}

// approvalLife is how long a person's yes stays good: it is taken by the
// handler of the same request within this time, or it is gone.
const approvalLife = 60 * time.Second

// seenLife is how long a request id that reached the person check is kept,
// so it cannot reach it again.
const seenLife = 10 * time.Minute

// maxSeen bounds the ids kept. Past it, the check is refused until old ids
// age out: an id is never forgotten early.
const maxSeen = 4096

// approvals holds the yeses of the person check. Each is bound to one
// request id and one digest of its command and canonical arguments, is
// good for approvalLife, and is taken once. None ever leaves the daemon:
// nothing a client sends carries one.
type approvals struct {
	mu      sync.Mutex
	seen    map[string]time.Time // request id: when it reached the check
	granted map[string]approval  // request id: its yes
}

type approval struct {
	digest  string
	expires time.Time
}

// begin records that the request with id reaches the person check. It is
// false for an id that reached it before, or when too many ids are kept.
func (a *approvals) begin(id string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen, a.granted = map[string]time.Time{}, map[string]approval{}
	}
	for k, at := range a.seen {
		if now.Sub(at) > seenLife {
			delete(a.seen, k)
		}
	}
	if _, dup := a.seen[id]; dup || len(a.seen) >= maxSeen {
		return false
	}
	a.seen[id] = now
	return true
}

// grant keeps the yes for id, bound to digest.
func (a *approvals) grant(id, digest string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.granted[id] = approval{digest: digest, expires: now.Add(approvalLife)}
}

// take uses the yes for id once: it is there, for digest, and not expired.
// A yes is gone after take, whatever it answers.
func (a *approvals) take(id, digest string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.granted[id]
	delete(a.granted, id)
	return ok && g.digest == digest && now.Before(g.expires)
}

// requestDigest is the SHA-256 of the command and its canonical arguments:
// the arguments as JSON with the keys of each object sorted and no space,
// numbers as written. No arguments and an empty object are the same.
func requestDigest(req api.Request) string {
	canon := []byte("{}")
	if a := bytes.TrimSpace(req.Args); len(a) > 0 {
		var v any
		dec := json.NewDecoder(bytes.NewReader(a))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil {
			if b, err := json.Marshal(v); err == nil { // map keys are sorted
				canon = b
			}
		} else {
			canon = a // the api package let only valid JSON through
		}
	}
	h := sha256.New()
	h.Write([]byte(req.Command))
	h.Write([]byte{0})
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil))
}

// confirmPerson runs the person check for a call that may ask for it. A yes
// is written to the audit and kept for this request; a no, and a check that
// could not run, are written too, and refused. run is the command a person
// runs, for the hint.
func (s *Server) confirmPerson(ctx context.Context, id Identity, req api.Request, text, run string, ex exchange) *out.Error {
	again := "run " + run + " again and confirm it; no flag lifts this stop"
	if s.cfg.Person == nil {
		oe := out.Errf(out.NeedsPerson, "there is no person check on this system, so "+run+" cannot be confirmed here; no flag lifts this stop",
			"%s is for a person only, and this zoyyad has no person check", req.Command)
		return s.personRefused(ctx, id, req, presence.None, "no-check", "no person check", oe)
	}
	digest := requestDigest(req)
	if !s.approvals.begin(req.ID, s.now()) {
		oe := out.Errf(out.NeedsPerson, again,
			"%s was not confirmed: its request id reached the person check before, or too many checks ran in the last minutes", req.Command)
		return s.personRefused(ctx, id, req, presence.None, "id-used", "request id used before", oe)
	}
	pctx, cancel := context.WithTimeout(ctx, personTimeout)
	defer cancel()
	kind, err := s.cfg.Person.Confirm(pctx, presence.Challenge{
		ID: req.ID, Digest: digest, Command: req.Command, Text: text,
		PID: id.PID, UID: id.UID, Accepted: ex.accepted, Prompt: ex.prompt,
	})
	if err != nil {
		why, class := "no person confirmed it", "failed"
		switch {
		case errors.Is(err, presence.ErrNoAnswer):
			why, class = "no person answered within 60 seconds", "no-answer"
		case errors.Is(err, presence.ErrCallerGone):
			why, class = "the calling process ended or changed during the check", "caller-gone"
		case errors.Is(err, presence.ErrNoCheck):
			why, class = "no person check could run for this caller ("+err.Error()+")", "check-not-run"
		case errors.Is(err, presence.ErrRefused):
			why, class = "the person check said no", "said-no"
		}
		oe := out.Errf(out.NeedsPerson, again, "%s is for a person only, and %s", req.Command, why)
		return s.personRefused(ctx, id, req, kind, class, err.Error(), oe)
	}
	if oe := s.recordPerson(ctx, id, req, digest, kind, "confirmed", store.OutcomeOK); oe != nil {
		return oe
	}
	s.approvals.grant(req.ID, digest, s.now())
	return nil
}

// now is the clock of the approvals.
func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// refusalWindow is the time in which the refusals of one account, command
// and class share one audit row.
const refusalWindow = time.Minute

// refusals folds repeated refusals of the person tier: the first refusal of
// each account, command and class in a window gets its row, the others in
// that window are counted, and the count goes into the next row of that
// key. Only callers with admin rights reach it, and its keys come from the
// tier table and a fixed set of classes, so it stays small.
type refusals struct {
	mu   sync.Mutex
	seen map[string]*foldedRefusals
}

type foldedRefusals struct {
	since time.Time // when the last row of this key was written
	count int       // refusals since then that got no row
}

// note says whether a refusal with key at now gets its own row, and how
// many refusals of that key were folded since its last row.
func (r *refusals) note(key string, now time.Time) (write bool, folded int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]*foldedRefusals{}
	}
	e := r.seen[key]
	if e != nil && now.Sub(e.since) < refusalWindow {
		e.count++
		return false, 0
	}
	if e != nil {
		folded = e.count
	}
	r.seen[key] = &foldedRefusals{since: now}
	return true, folded
}

// personRefused writes the refusal oe of a person-tier call to the audit
// and returns oe: kind is the check that was asked, class the kind of
// refusal. Repeats of the same account, command and class within a minute
// are folded into the next row's count. A refusal that cannot be recorded
// is still a refusal.
func (s *Server) personRefused(ctx context.Context, id Identity, req api.Request, kind presence.Kind, class, reason string, oe *out.Error) *out.Error {
	key := strconv.FormatUint(uint64(id.UID), 10) + "\x00" + req.Command + "\x00" + class
	write, folded := s.refusals.note(key, s.now())
	if !write {
		return oe
	}
	extra := []store.Arg{{Name: "refusal", Value: class}}
	if folded > 0 {
		extra = append(extra, store.Arg{Name: "folded", Value: strconv.Itoa(folded)})
	}
	if s.recordPerson(ctx, id, req, requestDigest(req), kind, reason, oe.Code, extra...) != nil {
		s.cfg.Log.Error("zoyyad could not record a refused person check", "command", req.Command)
	}
	return oe
}

// recordPerson writes one final audit row for an answer of the person
// tier: who asked, the command, the kind of check, the request's digest and
// why, and extra. The author is a person only on a yes.
func (s *Server) recordPerson(ctx context.Context, id Identity, req api.Request, digest string, kind presence.Kind, reason, outcome string, extra ...store.Arg) *out.Error {
	if s.cfg.Audit == nil {
		return logRefused()
	}
	who, name := authorOf(Call{Identity: id, Confirmed: outcome == store.OutcomeOK})
	if kind == "" {
		kind = presence.None
	}
	_, err := s.cfg.Audit.Audit(ctx, store.Entry{
		Who: who, Account: strconv.FormatUint(uint64(id.UID), 10), PID: id.PID, AgentName: name,
		Command: req.Command, Outcome: outcome,
		Args: append([]store.Arg{
			{Name: "person-check", Value: string(kind)},
			{Name: "request", Value: digest[:16]},
			{Name: "reason", Value: reason},
		}, extra...),
	})
	if err != nil {
		return logRefused()
	}
	return nil
}

// personData is the person check's part of `status`.
func (s *Server) personData(ctx context.Context) *api.PersonData {
	if s.cfg.Person == nil {
		return &api.PersonData{Kind: string(presence.None), Stops: "every person-tier change: none can be confirmed",
			CannotStop: "nothing", Problem: "this zoyyad has no person check"}
	}
	i := s.cfg.Person.Describe(ctx)
	return &api.PersonData{Kind: string(i.Kind), Stops: i.Stops, CannotStop: i.CannotStop, Problem: i.Problem}
}
