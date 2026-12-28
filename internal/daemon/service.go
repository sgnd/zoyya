package daemon

import (
	"context"
	"errors"
	"strconv"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// uninstallArgs are the arguments of `service uninstall`.
type uninstallArgs struct {
	KeepData bool `json:"keep_data"`
}

// serviceStopNeed is the evaluator of `service stop`: always person tier,
// confirmed against this run of zoyyad.
func (s *Server) serviceStopNeed(_ context.Context, c Call) (Need, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return Need{}, oe
	}
	if oe := s.refuseWhileManaged("`service stop`"); oe != nil {
		return Need{}, oe
	}
	return Need{
		Tier:    tier.TierPerson,
		Command: "sudo zoyya service stop",
		Text: "stop zoyyad: it records no connection until it starts again, " +
			"with `sudo zoyya service start` or at the next start of the computer; " +
			"in silent-deny or block-all the network stays closed meanwhile, but for DNS and localhost: " +
			"`sudo zoyya service start` or `sudo zoyya service uninstall` opens it again",
		State:   s.started,
		Preview: api.ServiceData{Action: "stop", DryRun: true},
	}, nil
}

// serviceStop writes the audit row of the stop, then ends the serving of
// zoyyad. The answer still reaches the caller: requests in flight get the
// shutdown grace. A stop that cannot be recorded is refused, as every
// change is, and zoyyad runs on.
func (s *Server) serviceStop(ctx context.Context, c Call) (any, *out.Error) {
	if oe := s.recordService(ctx, c, "service stop", nil, "stopping"); oe != nil {
		return nil, oe
	}
	s.cfg.Stop()
	return api.ServiceData{Action: "stop"}, nil
}

// serviceUninstallNeed is the evaluator of `service uninstall`: always
// person tier, confirmed against this run of zoyyad.
func (s *Server) serviceUninstallNeed(_ context.Context, c Call) (Need, *out.Error) {
	var a uninstallArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if oe := s.refuseWhileManaged("`service uninstall`"); oe != nil {
		return Need{}, oe
	}
	need := Need{
		Tier:    tier.TierPerson,
		Command: "sudo zoyya service uninstall",
		Text: "remove the zoyya service and delete its rules, settings and log in " +
			s.cfg.Paths.Dir + " and " + s.cfg.Paths.State,
		State:   s.started,
		Preview: api.ServiceData{Action: "uninstall", KeepData: a.KeepData, DryRun: true},
	}
	if a.KeepData {
		need.Command += " --keep-data"
		need.Text = "remove the zoyya service; its rules, settings and log stay"
	}
	return need, nil
}

// serviceUninstall writes the audit row of the uninstall. zoyyad changes
// nothing else: the service manager's files are outside what its unit lets
// it write, so the command line, which runs as root, removes the service
// and the data once this answer says a person confirmed it.
func (s *Server) serviceUninstall(ctx context.Context, c Call) (any, *out.Error) {
	var a uninstallArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	args := []store.Arg{{Name: "keep-data", Value: strconv.FormatBool(a.KeepData)}}
	if oe := s.recordService(ctx, c, "service uninstall", args, "confirmed"); oe != nil {
		return nil, oe
	}
	return api.ServiceData{Action: "uninstall", KeepData: a.KeepData}, nil
}

// recordService writes the audit row of a service command before it takes
// effect. A row whose outcome was not written still counts: the change was
// recorded as pending, which the chain shows.
func (s *Server) recordService(ctx context.Context, c Call, command string, args []store.Arg, after string) *out.Error {
	if s.cfg.Audit == nil {
		return logRefused()
	}
	id := c.Identity
	who, name := authorOf(c)
	err := s.cfg.Audit.Change(ctx, store.Entry{
		Who: who, Account: strconv.FormatUint(uint64(id.UID), 10), PID: id.PID, AgentName: name,
		Command: command, StateBefore: s.started, Args: args,
	}, func(context.Context) (string, error) { return after, nil })
	if err != nil && !errors.Is(err, store.ErrOutcomeNotRecorded) {
		return logRefused()
	}
	return nil
}
