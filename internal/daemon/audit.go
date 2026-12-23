package daemon

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// logData is the log's line of `status`, or nil when no log is wired. An
// open log also gives its last row.
func (s *Server) logData(ctx context.Context) *api.LogData {
	switch {
	case s.cfg.Audit != nil:
		d := &api.LogData{State: "open"}
		page, err := s.cfg.Audit.List(ctx, store.ListOptions{Limit: 1})
		var ce *store.ChainError
		switch {
		case errors.As(err, &ce):
			return &api.LogData{State: "invalid", Problem: ce.Error()}
		case err != nil:
			return &api.LogData{State: "failed", Problem: "the log cannot be read"}
		}
		if len(page.Rows) == 1 {
			r := page.Rows[0]
			d.LastRow = &api.Row{Seq: r.Seq, At: r.At, Outcome: r.Outcome}
		}
		return d
	case s.cfg.LogProblem == nil:
		return nil
	case errors.Is(s.cfg.LogProblem, store.ErrChainBroken):
		return &api.LogData{State: "invalid", Problem: s.cfg.LogProblem.Error()}
	}
	return &api.LogData{State: "failed", Problem: s.cfg.LogProblem.Error()}
}

// auditList answers `audit list`: one page of the rows the caller may
// read, the newest first. Root reads every account's rows, any other
// account its own; a caller that may be an AI agent reads only while
// agent-read is on.
func (s *Server) auditList(ctx context.Context, c Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	var a api.AuditListArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	o, oe := auditQuery(a)
	if oe != nil {
		return nil, oe
	}
	account, oe := s.auditReader(ctx, c.Identity)
	if oe != nil {
		return nil, oe
	}
	o.Account = account
	page, err := s.cfg.Audit.List(ctx, o)
	if err != nil {
		return nil, notOpen(err)
	}
	rows := make([]api.AuditRow, len(page.Rows))
	for i, r := range page.Rows {
		rows[i] = auditRow(r)
	}
	rows, cut := withinBytes(rows)
	if oe := s.recordRead(ctx, c, accountsWord(account)); oe != nil {
		return nil, oe
	}
	return api.AuditListData{Accounts: accountsWord(account), Entries: rows, More: page.More || cut}, nil
}

// auditQuery checks the arguments of `audit list` and makes the query of
// the log from them.
func auditQuery(a api.AuditListArgs) (store.ListOptions, *out.Error) {
	o := store.ListOptions{Who: store.Who(a.Who), Before: a.Before, Limit: a.Limit}
	for _, w := range []struct {
		name, value string
		to          *time.Time
	}{{"since", a.Since, &o.Since}, {"until", a.Until, &o.Until}} {
		if w.value == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, w.value)
		if err != nil {
			return o, out.Usage("--%s must be a time in RFC 3339 when it reaches zoyyad", w.name)
		}
		*w.to = t
	}
	switch {
	case a.Who != "" && !slices.Contains(store.Authors(), o.Who):
		return o, out.Usage("--who takes %s", authorsText())
	case !o.Since.IsZero() && !o.Until.IsZero() && o.Until.Before(o.Since):
		return o, out.Usage("--until is before --since")
	case a.Limit < 0 || a.Limit > store.MaxList:
		return o, out.Usage("the limit of one answer is 1 to %d", store.MaxList)
	case a.Before < 0:
		return o, out.Usage("a row number is negative")
	}
	return o, nil
}

func authorsText() string {
	ws := make([]string, 0, len(store.Authors()))
	for _, w := range store.Authors() {
		ws = append(ws, string(w))
	}
	return strings.Join(ws, ", ")
}

// auditReader says whose rows id may read: every account ("") or its own.
// A caller that may be an AI agent reads only while agent-read is on.
// show-other-users is of connections only: the audit of another account is
// root's to read.
func (s *Server) auditReader(ctx context.Context, id Identity) (string, *out.Error) {
	if maybeAgent(id) && !s.switches(ctx)("agent-read") {
		return "", out.Errf(out.ServiceDenied, "a person can let AI agents read it: `sudo zoyya config set agent-read on`",
			"agent-read is off: an AI agent may not read the record of changes, and zoyyad cannot rule out that this caller is one")
	}
	if id.Admin {
		return "", nil
	}
	return strconv.FormatUint(uint64(id.UID), 10), nil
}

func auditRow(r store.Row) api.AuditRow {
	return api.AuditRow{Seq: r.Seq, At: r.At, Ref: r.Ref, Who: string(r.Who), Account: r.Account, PID: r.PID,
		Program: r.Program, AgentName: r.AgentName, Command: r.Command, Args: r.Args, DryRun: r.DryRun,
		Outcome: r.Outcome, StateBefore: r.StateBefore, StateAfter: r.StateAfter, Prev: r.Prev, Hash: r.Hash}
}

// auditCheck answers `audit check`: the chain from the last pruned row to
// the head, or AUDIT_INVALID with the first row that does not check. A log
// that did not open at start answers why.
func (s *Server) auditCheck(ctx context.Context, _ Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	res, err := s.cfg.Audit.Check(ctx)
	if err != nil {
		return nil, notOpen(err)
	}
	return api.AuditCheckData{Rows: res.Rows, From: api.AuditHead(res.From), Head: api.AuditHead(res.Head)}, nil
}

// notOpen turns a failure of the log into its answer: AUDIT_INVALID for a
// chain that does not check, LOG_FAILED for anything else.
func notOpen(err error) *out.Error {
	var ce *store.ChainError
	if errors.As(err, &ce) {
		return out.Errf(out.AuditInvalid, "keep the database as it is for review; read the log with `zoyya service read`",
			"the record of changes does not check from row %d: %s", ce.Seq, ce.Why)
	}
	return logFailed()
}

func logFailed() *out.Error {
	return out.Errf(out.LogFailed, "read the log with `zoyya service read`", "zoyyad cannot read its log")
}
