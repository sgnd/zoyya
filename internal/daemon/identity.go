package daemon

import (
	"context"
	"encoding/json"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

// Identity is who makes one request. The account comes from the kernel; the
// caller from a look at the processes above the peer and, only to make it an
// agent, the request.
type Identity struct {
	UID    uint32
	GID    uint32
	PID    int32
	Admin  bool // the account is root
	Caller caller.Caller
}

// agentSaid names the agent of a caller that marked itself one.
const agentSaid = "said by the caller"

// noEnv is the caller's environment as zoyyad sees it: nothing. The look at
// the processes above reads the variables of each process where the system
// lets it.
func noEnv(string) (string, bool) { return "", false }

// identify builds the identity of a request with caller.Detect. zoyyad sees
// no terminal of its caller, so it never takes one for a person: a caller
// with no agent above it is a script until the person check says more. A
// look that did not run or did not finish (no look is wired, the kernel gave
// no process id) makes the caller unknown. Nothing in the request can clear
// the agent mark: claim.Agent false changes nothing.
func (s *Server) identify(p transport.Peer, claim api.Claim) Identity {
	id := Identity{UID: p.UID, GID: p.GID, PID: p.PID, Admin: p.UID == 0}
	var ancestors func() (string, bool)
	if s.cfg.Ancestors != nil && p.PID > 0 {
		ancestors = func() (string, bool) { return s.cfg.Ancestors(p.PID) }
	}
	id.Caller = caller.Detect(noEnv, false, ancestors)
	if claim.Agent && !id.Caller.IsAgent() {
		id.Caller = caller.Caller{Kind: caller.Agent, Agent: agentSaid}
	}
	return id
}

// PersonCheck asks the operating system for a person's yes to one exact
// change. It returns nil only on that yes; anything else, an error from the
// check included, is a no.
type PersonCheck interface {
	Confirm(ctx context.Context, c Challenge) error
}

// personTimeout is how long a person has to answer the person check.
const personTimeout = 60 * time.Second

// Challenge is the change a person is asked to confirm.
type Challenge struct {
	ID      string
	Command string
	Args    json.RawMessage
	// Text is the change in the daemon's words, never the client's: what the
	// person check shows the person.
	Text string
}

// mayAskPerson reports whether the person check may be offered for a call
// from c: only when no agent was found and the look finished. An agent, and
// a caller that is unknown, are stopped first: unknown is never a person.
func mayAskPerson(c caller.Caller) bool {
	return c.Kind == caller.Person || c.Kind == caller.Script
}

// authorise decides whether id may run the command with key k at tier t. It
// runs before any handler. need is what the evaluator of a change command
// said, nil for any other command. A tier above read runs only for a change
// command: a person-tier call needs the person check, a change-tier call
// needs admin rights, and the other tiers need the checks of their confirm
// cases, which come later.
func (s *Server) authorise(ctx context.Context, k tier.Key, t tier.Tier, id Identity, req api.Request, need *Need) *out.Error {
	run := "`zoyya " + req.Command + "` with the same arguments"
	var text string
	if need != nil {
		text = need.Text
		if need.Command != "" {
			run = "`" + need.Command + "`"
		}
	}
	switch {
	case t == tier.TierRead:
		return nil
	case t == tier.TierPerson && !mayAskPerson(id.Caller):
		return out.Errf(out.NeedsPerson,
			"stop and ask the person to run "+run+" in their own terminal; no flag lifts this stop",
			"%s is for a person only, and zoyyad could not rule out an AI agent as the caller", req.Command)
	case tier.AdminOf(k) && !id.Admin:
		return out.Errf(out.AdminRequired, "run it again with sudo",
			"%s changes the firewall and needs admin rights", req.Command)
	case t == tier.TierPerson:
		if s.cfg.Person == nil {
			return out.Errf(out.NeedsPerson, "there is no person check on this system yet, so "+run+" cannot be confirmed here; no flag lifts this stop",
				"%s is for a person only, and this zoyyad has no person check yet", req.Command)
		}
		pctx, cancel := context.WithTimeout(ctx, personTimeout)
		defer cancel()
		if err := s.cfg.Person.Confirm(pctx, Challenge{ID: req.ID, Command: req.Command, Args: req.Args, Text: text}); err != nil {
			return out.Errf(out.NeedsPerson, "run "+run+" again and confirm it; no flag lifts this stop",
				"%s is for a person only, and no person confirmed it", req.Command)
		}
		return nil
	case t == tier.TierChange && need != nil:
		return nil
	}
	return out.Errf(out.TierMissing,
		"this is a bug in zoyya: no check of the safety tier runs yet in zoyyad; report it, no flag lifts this stop",
		"%s is above read tier and zoyyad does not check that tier yet, so it does not run", req.Command)
}
