package daemon

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// The bounds of the read rows. An account reads with three commands, each
// in one scope (its own rows, or every account's for root), so three rows a
// window give each of its keys a row. Any account may read, so the accounts
// with rows in one window are bounded too: root and 19 others, at most 60
// rows a window in all, however many user ids reach the socket. With a
// window of ten minutes that is at most about 3.2 million rows a year, and
// one agent reading without pause writes at most about 158,000; the audit's
// row limit (store.AuditMaxRows) holds the rest.
const (
	// readWindow is the time in which the reads of one account, command
	// and scope share one audit row.
	readWindow = 10 * time.Minute
	// maxReadRowsPerAccount is the most read rows of one account a window.
	maxReadRowsPerAccount = 3
	// maxReadAccounts is the most accounts with read rows in one window,
	// root among them, which always has its place.
	maxReadAccounts = 20
	// maxWaitingAccounts bounds the accounts whose counts wait for a row.
	// The counts of an account past it wait unattributed, for root's next
	// row: only root reads every account's rows.
	maxWaitingAccounts = 1024
	// maxStopRows is the most rows a clean stop writes for the counts that
	// wait; the rest go into one unattributed row.
	maxStopRows = 64
	// heavyReadWindow is the window of an account over its share of read
	// rows while the audit is full (store.ReadHeavy): one summary row a day
	// for each command and scope, with the count of the reads between.
	heavyReadWindow = 24 * time.Hour
)

// rootAccount is the account of root, as the audit names it.
const rootAccount = "0"

// reads folds the audit rows of the reads by a caller that may be an AI
// agent. In each window the first read of a key (account, command, scope)
// gets a row, within the bounds above. Every other read is counted for its
// own account, and the count goes into that account's next read row
// (folded), so a row never carries another account's reads. A read of a
// key whose row is being written waits for that write and shares its
// result.
type reads struct {
	window time.Duration // 0: readWindow
	mu     sync.Mutex
	start  time.Time             // the start of this window
	keys   map[string]*readWrite // the keys with a row in this window
	rows   map[string]int        // the read rows of each account in this window
	counts map[string]int        // per account: reads in no row yet
	other  int                   // reads of accounts past maxWaitingAccounts
	since  map[string]time.Time  // per account: the first read in no row yet
}

// readWrite is the row of one key in one window: done is closed when its
// write ended, and err says how.
type readWrite struct {
	done chan struct{}
	err  error
}

// readNote is what note decided for one read.
type readNote struct {
	write  *readWrite // the row this read writes; nil when it writes none
	wait   *readWrite // the row being written that this read waits for
	folded int        // for write: the account's reads in no row yet
	since  time.Time  // for write: when the first of them was
	other  int        // for write by root: the unattributed reads
}

// note decides for a read of key by account at now.
func (r *reads) note(account, key string, now time.Time) readNote {
	r.mu.Lock()
	defer r.mu.Unlock()
	window := r.window
	if window == 0 {
		window = readWindow
	}
	if r.keys == nil || now.Sub(r.start) >= window || now.Before(r.start) {
		r.keys, r.rows, r.start = map[string]*readWrite{}, map[string]int{}, now
	}
	if r.counts == nil {
		r.counts, r.since = map[string]int{}, map[string]time.Time{}
	}
	if w, ok := r.keys[key]; ok {
		select {
		case <-w.done:
			r.countLocked(account, now)
			return readNote{}
		default:
			return readNote{wait: w}
		}
	}
	if !r.roomLocked(account) {
		r.countLocked(account, now)
		return readNote{}
	}
	w := &readWrite{done: make(chan struct{})}
	r.keys[key] = w
	r.rows[account]++
	n := readNote{write: w, folded: r.counts[account], since: r.since[account]}
	delete(r.counts, account)
	delete(r.since, account)
	if account == rootAccount {
		n.other, r.other = r.other, 0
	}
	return n
}

// roomLocked says whether account may have one more row in this window.
func (r *reads) roomLocked(account string) bool {
	if n, ok := r.rows[account]; ok {
		return n < maxReadRowsPerAccount
	}
	others := len(r.rows)
	if _, ok := r.rows[rootAccount]; ok {
		others--
	}
	return account == rootAccount || others < maxReadAccounts-1
}

// countLocked counts a read that gets no row for its account.
func (r *reads) countLocked(account string, now time.Time) {
	if r.counts == nil {
		r.counts, r.since = map[string]int{}, map[string]time.Time{}
	}
	if _, ok := r.counts[account]; ok || len(r.counts) < maxWaitingAccounts {
		if r.counts[account] == 0 {
			r.since[account] = now
		}
		r.counts[account]++
		return
	}
	r.other++
}

// waited counts a read that waited for a row that was written.
func (r *reads) waited(account string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.countLocked(account, now)
}

// written ends the write of n's row for key: on failure the counts it
// carried wait again, and the next read of key tries for a row again.
func (r *reads) written(account, key string, n readNote, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.keys[key] == n.write {
			delete(r.keys, key)
			r.rows[account]--
		}
		if n.folded > 0 {
			if old, ok := r.since[account]; !ok || n.since.Before(old) {
				r.since[account] = n.since
			}
		}
		r.counts[account] += n.folded
		r.other += n.other
	}
	n.write.err = err
	close(n.write.done)
}

// waiting takes the counts that wait for a row, for the rows of a stop.
func (r *reads) waiting() (map[string]int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	counts, other := r.counts, r.other
	r.counts, r.other, r.since = nil, 0, nil
	return counts, other
}

// recordRead writes the audit row of a read of the log's rows by a caller
// that may be an AI agent, or counts it into a later row of its account.
// accounts says whose rows it read: api.AccountsAll or api.AccountsOwn.
// The row names the caller, the command and the scope, never what was read.
// A read whose row cannot be written, and a read that waited for that row,
// is refused, so its data is not sent.
func (s *Server) recordRead(ctx context.Context, c Call, accounts string) *out.Error {
	if !maybeAgent(c.Identity) || s.cfg.Audit == nil {
		return nil
	}
	account := strconv.FormatUint(uint64(c.Identity.UID), 10)
	// An account over its share of read rows while the audit is full gets
	// one row a day per key; every other account keeps its usual rows.
	r := &s.reads
	if s.cfg.Audit.ReadHeavy(account) {
		r = &s.heavyReads
	}
	key := account + "\x00" + c.Request.Command + "\x00" + accounts
	now := s.now()
	n := r.note(account, key, now)
	switch {
	case n.wait != nil:
		select {
		case <-n.wait.done:
		case <-ctx.Done():
			return readNotRecorded()
		}
		if n.wait.err != nil {
			return readNotRecorded()
		}
		r.waited(account, now)
		return nil
	case n.write == nil:
		return nil
	}
	who, name := authorOf(c)
	args := []store.Arg{{Name: "accounts", Value: accounts}}
	if n.folded > 0 {
		args = append(args, store.Arg{Name: "folded", Value: strconv.Itoa(n.folded)},
			store.Arg{Name: "since", Value: n.since.UTC().Format(time.RFC3339)})
	}
	if n.other > 0 {
		args = append(args, store.Arg{Name: "other-accounts", Value: strconv.Itoa(n.other)})
	}
	_, err := s.cfg.Audit.Audit(ctx, store.Entry{Who: who, Account: account, PID: c.Identity.PID, AgentName: name,
		Command: c.Request.Command, Args: args, Outcome: store.OutcomeOK})
	r.written(account, key, n, err)
	if err != nil {
		s.cfg.Log.Error("zoyyad could not record a read by an AI agent", "command", c.Request.Command)
		return readNotRecorded()
	}
	return nil
}

func readNotRecorded() *out.Error {
	return out.Errf(out.LogFailed, "read the log with `zoyya service read`",
		"zoyyad cannot record this read by an AI agent in its log, so it does not answer it")
}

// CommandAgentReads is the command of the rows a clean stop writes for the
// reads by AI agents that were counted and are in no row yet.
const CommandAgentReads = "agent reads"

// recordWaitingReads writes the counts of agent reads that are in no row
// yet: one row for each account, at most maxStopRows, the rest in one row
// with no account. zoyyad calls it when it stops cleanly; a crash loses
// them.
func (s *Server) recordWaitingReads(ctx context.Context) {
	if s.cfg.Audit == nil {
		return
	}
	counts, other := s.reads.waiting()
	hc, ho := s.heavyReads.waiting()
	for a, n := range hc {
		if counts == nil {
			counts = map[string]int{}
		}
		counts[a] += n
	}
	other += ho
	accounts := make([]string, 0, len(counts))
	for a := range counts {
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	for i, a := range accounts {
		if i >= maxStopRows {
			other += counts[a]
			continue
		}
		s.writeWaiting(ctx, a, "folded", counts[a])
	}
	if other > 0 {
		s.writeWaiting(ctx, "", "other-accounts", other)
	}
}

func (s *Server) writeWaiting(ctx context.Context, account, name string, n int) {
	if _, err := s.cfg.Audit.Audit(ctx, store.Entry{Who: store.WhoDaemon, Account: account,
		Command: CommandAgentReads, Args: []store.Arg{{Name: name, Value: strconv.Itoa(n)}},
		Outcome: store.OutcomeOK}); err != nil {
		s.cfg.Log.Error("zoyyad could not record the reads by AI agents that wait for a row", "error", err)
	}
}
