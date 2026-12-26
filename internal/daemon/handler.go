package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/tier"
)

// Call is one authorised request as a handler sees it.
type Call struct {
	Identity Identity
	Request  api.Request
	// Plan is what the evaluator of a change command made: the handler
	// applies that plan, never one worked out again from a state that may
	// have moved. nil for a read command.
	Plan any
	// Confirmed says a person said yes to this call at the person check.
	Confirmed bool
}

// Handler answers one command. It must return when ctx ends.
type Handler func(ctx context.Context, c Call) (any, *out.Error)

// Reply is what a handler returns when it has more to say than its data: the
// approvals a dry run lists, and warnings that go beside the result.
type Reply struct {
	Data      any
	WouldNeed []string
	Warnings  []string
}

// Need is what one call to a change command needs, once its arguments and
// the state are known.
type Need struct {
	// Tier is the tier of this call. It is at least the tier of the command.
	Tier tier.Tier
	// Command is the whole command line a person runs, for the hint of a
	// refusal. It holds only values that were validated, quoted for a shell.
	Command string
	// Text is the change in the daemon's words, for the person check.
	Text string
	// Preview is the answer of a dry run.
	Preview any
	// Plan is handed to the handler as Call.Plan.
	Plan any
	// Yes is the protected or dangerous tier whose flag (--yes) the call
	// needs besides its tier, also when that tier is person: a person's
	// yes at the person check does not stand in for it. 0: none.
	Yes tier.Tier
	// State names the state the plan was judged against. The call is judged
	// again after the tier check; when a person confirmed it and State
	// differs, the state moved and the call is refused with RULE_CHANGED.
	State string
}

// Evaluator works out what a call to a change command needs. It runs under
// the writer's lock twice: before the tier check, and again in the same
// critical section as the handler, so the tier is judged against the state
// the handler writes to. It returns a usage error for arguments that are not
// valid, before any tier check.
type Evaluator func(ctx context.Context, c Call) (Need, *out.Error)

type change struct {
	eval   Evaluator
	handle Handler
}

// ErrAboveRead is the refusal to register a handler for a command above read
// tier, or one with a case that needs more: nothing in the daemon checks
// those tiers for a plain handler, so such a handler must not be reachable.
var ErrAboveRead = errors.New("only read-tier commands can have a handler until the person check exists")

// ErrNotEnforced is the refusal to register a change handler for a command
// whose tier the daemon cannot check yet.
var ErrNotEnforced = errors.New("only change-tier and person-tier commands can have an evaluator")

// Handle registers h for the command written as its words. The command must
// have a tier row, be read tier with no case that needs more, and have no
// handler yet.
func (s *Server) Handle(command string, h Handler) error {
	k, ok := tier.KeyOf(command)
	if !ok {
		return fmt.Errorf("%q has no tier row", command)
	}
	if t, _ := tier.TierOf(k); t != tier.TierRead || len(tier.ConfirmsOf(k)) > 0 {
		return fmt.Errorf("%s is %s tier: %w", command, t, ErrAboveRead)
	}
	if h == nil {
		return fmt.Errorf("%s: no handler", command)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.handlers[k]; dup {
		return fmt.Errorf("%s has a handler already", command)
	}
	s.handlers[k] = h
	return nil
}

// HandleChange registers a handler for a command of change or person tier
// together with the evaluator that says what each call needs. The daemon
// checks the tier the evaluator names, which must be the command's base tier
// or one its confirm rows name: a person-tier call is refused for an agent
// and an unknown caller and waits for the person check, and every call needs
// admin rights. The command must have a tier row of change or person, an
// evaluator and a handler, and no handler yet. A call whose tier is
// protected, dangerous or safety is refused until those tiers are checked.
func (s *Server) HandleChange(command string, ev Evaluator, h Handler) error {
	k, ok := tier.KeyOf(command)
	if !ok {
		return fmt.Errorf("%q has no tier row", command)
	}
	if t, _ := tier.TierOf(k); t != tier.TierChange && t != tier.TierPerson {
		return fmt.Errorf("%s is %s tier: %w", command, t, ErrNotEnforced)
	}
	if ev == nil || h == nil {
		return fmt.Errorf("%s: a change needs an evaluator and a handler", command)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.changes[k]; dup {
		return fmt.Errorf("%s has a handler already", command)
	}
	s.changes[k] = change{eval: ev, handle: h}
	return nil
}

func (s *Server) handler(k tier.Key) Handler {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handlers[k]
}

func (s *Server) change(k tier.Key) (change, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.changes[k]
	return c, ok
}

// configSnapshot is the snapshot in force, or nil when no store is wired.
func (s *Server) configSnapshot(ctx context.Context) *config.Snapshot {
	if s.cfg.Store == nil {
		return nil
	}
	snap, err := s.cfg.Store.Load(ctx)
	if err != nil {
		return nil
	}
	return snap
}

// kindName is the word for a caller kind in an answer.
func kindName(k caller.Kind) string {
	switch k {
	case caller.Person:
		return "person"
	case caller.Agent:
		return "agent"
	case caller.Script:
		return "script"
	}
	return "unknown"
}

// configShow answers `config show` from the snapshot in force: every
// setting, and what the store made of each file.
func (s *Server) configShow(ctx context.Context, _ Call) (any, *out.Error) {
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return nil, noConfig()
	}
	return snap.Show(), nil
}

func noConfig() *out.Error {
	return out.Errf(out.ConfigInvalid, "read the log with `zoyya service read`", "zoyyad has no configuration loaded")
}

func (s *Server) status(ctx context.Context, c Call) (any, *out.Error) {
	id := c.Identity
	cd := api.CallerData{Account: "user", UID: id.UID, Kind: kindName(id.Caller.Kind), Agent: id.Caller.Agent}
	if id.Admin {
		cd.Account = "admin"
	}
	sd := api.StatusData{Service: s.serviceState(), Version: s.cfg.Version, API: api.Version, Caller: cd, Log: s.logData(ctx),
		Person: s.personData(ctx), Names: s.namesData()}
	if snap := s.configSnapshot(ctx); snap != nil {
		// The mode in force, which the sensor applies; a mode the files name
		// that is not built yet is shown apart, never as in force.
		set := snap.Mode()
		mode := config.ModeInForce(set)
		sd.Mode, sd.FailAction = string(mode), config.FailAction(config.ModeInForce(snap.FailMode()))
		sd.Waits = modeWait(snap)
		if set != mode {
			sd.ModeSet = string(set)
		}
		if v, ok := snap.Settings().Get("profile"); ok {
			sd.Profile = v.Text
		}
		sd.NotInForce = snap.NotInForce()
		sd.RuleCount = len(snap.Local().Rules) + len(snap.ManagedRules().Rules)
		sd.Generation = snap.Generation()
		sd.Files = snap.Files()
	}
	return sd, nil
}

// modeWait is the block-all of snap that waits for its confirmation, or
// nil.
func modeWait(snap *config.Snapshot) *api.ModeWait {
	to, at, pending := snap.Rollback()
	if !pending {
		return nil
	}
	return &api.ModeWait{To: string(to), At: at}
}

// serviceState is "degraded" while the sensor's programs line fails (the
// sensor does not run, in any mode) or its queue line fails (a queue that
// ended holds a strict mode in its drop state), else "running".
func (s *Server) serviceState() string {
	if s.cfg.Sensor != nil {
		for _, c := range s.cfg.Sensor.Checks() {
			if (c.Name == sensor.QueueCheckName || c.Name == sensor.ProgramsCheckName) && c.Status == sensor.Fail {
				return "degraded"
			}
		}
	}
	return "running"
}

// namesData is the sensor's check of complete host names, for status.
func (s *Server) namesData() *api.NamesData {
	if s.cfg.Sensor == nil {
		return nil
	}
	for _, c := range s.cfg.Sensor.Checks() {
		if c.Name == sensor.NamesCompleteCheck {
			return &api.NamesData{Complete: c.Status == sensor.OK, Message: c.Message}
		}
	}
	return nil
}
