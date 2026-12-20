package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

// Call is one authorised request as a handler sees it.
type Call struct {
	Identity Identity
	Request  api.Request
}

// Handler answers one command. It must return when ctx ends.
type Handler func(ctx context.Context, c Call) (any, *out.Error)

// ErrAboveRead is the refusal to register a handler for a command above read
// tier, or one with a case that needs more: nothing in the daemon checks
// those tiers yet, so such a handler must not be reachable.
var ErrAboveRead = errors.New("only read-tier commands can have a handler until the person check exists")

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

func (s *Server) handler(k tier.Key) Handler {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handlers[k]
}

// StatusData is the answer of `status` in this first slice: the daemon runs,
// and who it takes the caller for.
type StatusData struct {
	Service string     `json:"service"` // "running"
	Version string     `json:"version"`
	API     int        `json:"api"`
	Caller  CallerData `json:"caller"`
	Log     *LogData   `json:"log,omitempty"` // nil: no log is wired
}

// CallerData is who the daemon takes the caller for.
type CallerData struct {
	Account string `json:"account"` // "admin" or "user"
	UID     uint32 `json:"uid"`
	Kind    string `json:"kind"` // "person", "agent", "script" or "unknown"
	Agent   string `json:"agent,omitempty"`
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
	snap, err := s.cfg.Store.Load(ctx)
	if err != nil || snap == nil {
		return nil, out.Errf(out.ConfigInvalid, "read the log with `zoyya service read`",
			"zoyyad has no configuration loaded")
	}
	return snap.Show(), nil
}

func (s *Server) status(_ context.Context, c Call) (any, *out.Error) {
	id := c.Identity
	cd := CallerData{Account: "user", UID: id.UID, Kind: kindName(id.Caller.Kind), Agent: id.Caller.Agent}
	if id.Admin {
		cd.Account = "admin"
	}
	return StatusData{Service: "running", Version: s.cfg.Version, API: api.Version, Caller: cd, Log: s.logData()}, nil
}
