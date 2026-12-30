package daemon

import (
	"context"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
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

// personTimeout is how long a person has to answer the person check.
const personTimeout = 60 * time.Second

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
// cases, which come later. ex is the connection the call came on: when it
// was accepted, and how to show the person a prompt.
func (s *Server) authorise(ctx context.Context, k tier.Key, t tier.Tier, id Identity, req api.Request, need *Need, ex exchange) *out.Error {
	run := "`zoyya " + req.Command + "` with the same arguments"
	var text string
	if need != nil {
		text = need.Text
		if need.Command != "" {
			run = "`" + need.Command + "`"
		}
	}
	// A change that names a flag (a protected rule, many rules) reaches here
	// as person tier (see handle). The command the person is told to run
	// carries the flag, and the hint names the way a script makes such a
	// change.
	confirm := need != nil && need.Yes != 0
	if confirm && need.Command != "" {
		if cf, ok := confirmOf(k, need.Yes); ok && cf.Flag != "" {
			run = "`" + need.Command + " " + cf.Flag + "`"
		}
	}
	oe := s.authoriseTier(ctx, k, t, id, req, need, ex, text, run)
	if oe != nil && confirm && out.Code(oe.Code) != out.AdminRequired && out.ExitFor(out.Code(oe.Code)) == out.ExitApproval {
		oe.Hint += "; " + plannedChange
	}
	return oe
}

// plannedChange is the way a script makes a planned change of a protected
// rule or many rules: a hand edit of rules.toml, whose parts that tighten
// apply at once and whose other parts wait for a person.
const plannedChange = "a script makes a planned change by editing rules.toml as root instead: " +
	"zoyyad applies the parts that tighten (an allow rule removed) at once, with an audit row, and holds the rest for a person"

// authoriseTier is authorise after the tier is final.
func (s *Server) authoriseTier(ctx context.Context, k tier.Key, t tier.Tier, id Identity, req api.Request, need *Need, ex exchange, text, run string) *out.Error {
	// An approval flag stands for a person's yes, so it is read only from a
	// caller that may be a person, and the person check follows it.
	if need != nil && need.Yes != 0 && mayAskPerson(id.Caller) {
		// Asked first, so a person is not asked for a change that will be
		// refused anyway.
		if oe := approved(k, need.Yes, req, need.Command); oe != nil {
			return oe
		}
	}
	switch {
	case t == tier.TierRead:
		return nil
	case t == tier.TierPerson && !mayAskPerson(id.Caller):
		oe := out.Errf(out.NeedsPerson,
			"stop and ask the person to run "+run+" in their own terminal; no flag lifts this stop",
			"%s is for a person only, and zoyyad could not rule out an AI agent as the caller", req.Command)
		// Only a caller with admin rights gets an audit row here: any account
		// may send this request, and its refusal changes nothing.
		if !id.Admin {
			return oe
		}
		return s.personRefused(ctx, id, req, presence.None, "agent", "an AI agent may be the caller", oe)
	case tier.AdminOf(k) && !id.Admin:
		return out.Errf(out.AdminRequired, "run it again with sudo",
			"%s changes the firewall and needs admin rights", req.Command)
	case t == tier.TierPerson:
		return s.confirmPerson(ctx, id, req, text, run, ex)
	case t == tier.TierChange && need != nil:
		return nil
	}
	return out.Errf(out.TierMissing,
		"this is a bug in Zoyya: no check of the safety tier runs yet in zoyyad; report it, no flag lifts this stop",
		"%s is above read tier and zoyyad does not check that tier yet, so it does not run", req.Command)
}

// confirmOf is the confirm row of command k at tier t.
func confirmOf(k tier.Key, t tier.Tier) (tier.Confirm, bool) {
	for _, cf := range tier.ConfirmsOf(k) {
		if cf.Tier == t {
			return cf, true
		}
	}
	return tier.Confirm{}, false
}

// approved checks the flag a protected or dangerous call needs: its confirm
// row names it (--yes or --allow-dangerous), and the caller passed it. run
// is the command a person runs, for the hint.
func approved(k tier.Key, t tier.Tier, req api.Request, run string) *out.Error {
	cf, ok := confirmOf(k, t)
	if !ok {
		return out.Errf(out.TierMissing, "this is a bug in Zoyya: report it, no flag lifts this stop",
			"%s was judged %s tier, which its row does not name", req.Command, t)
	}
	code := out.ConfirmRequired
	given := req.Approve.Yes
	switch {
	case cf.Flag == "--allow-dangerous":
		code, given = out.PolicyBlocked, req.Approve.AllowDangerous
	case t == tier.TierProtected:
		code = out.ProtectedTarget
	}
	if given {
		return nil
	}
	return out.Errf(code, "a person runs it again with "+cf.Flag+" and confirms it at the person check, with an admin's password or a typed code: `"+run+" "+cf.Flag+"`",
		"%s needs a person's yes: %s; nothing was changed", req.Command, cf.When)
}
