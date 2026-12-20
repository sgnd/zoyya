package daemon

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// AuditListData is the answer of `audit list`: the newest rows first.
type AuditListData struct {
	Entries []store.Row `json:"entries"`
}

// LogData is what `status` says of the log.
type LogData struct {
	State   string `json:"state"`             // "open", "invalid" (the chain does not check) or "failed"
	Problem string `json:"problem,omitempty"` // why it is not open
}

// logData is the log's line of `status`, or nil when no log is wired.
func (s *Server) logData() *LogData {
	switch {
	case s.cfg.Audit != nil:
		return &LogData{State: "open"}
	case s.cfg.LogProblem == nil:
		return nil
	case errors.Is(s.cfg.LogProblem, store.ErrChainBroken):
		return &LogData{State: "invalid", Problem: s.cfg.LogProblem.Error()}
	}
	return &LogData{State: "failed", Problem: s.cfg.LogProblem.Error()}
}

// auditList answers `audit list` with the newest 100 rows. An admin sees
// every account's rows, any other caller only its own. The filters of the
// command (--since, --until, --who) wait for the time words of the command
// line; until then a request that names one is refused, never ignored.
func (s *Server) auditList(ctx context.Context, c Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	if a := bytes.TrimSpace(c.Request.Args); len(a) > 0 && !bytes.Equal(a, []byte("{}")) {
		return nil, out.Errf(out.NotBuilt, "run `zoyya audit list` without filters",
			"the filters of audit list are not built yet")
	}
	o := store.ListOptions{}
	if !c.Identity.Admin {
		o.Account = strconv.FormatUint(uint64(c.Identity.UID), 10)
	}
	rows, err := s.cfg.Audit.List(ctx, o)
	if err != nil {
		return nil, notOpen(err)
	}
	if rows == nil {
		rows = []store.Row{}
	}
	return AuditListData{Entries: rows}, nil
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
	return res, nil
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
