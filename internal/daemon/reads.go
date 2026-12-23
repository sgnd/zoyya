package daemon

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// readWindow is the time in which the reads of one account, command and
// scope share one audit row.
const readWindow = time.Minute

// maxReadRows is the most read rows one window writes, over every key. Any
// account may read, so the rows of many accounts are bounded together: an
// account with a range of user ids cannot grow the audit faster than this.
const maxReadRows = 60

// reads folds the audit rows of the reads by a caller that may be an AI
// agent. In each window the first read of a key (account, command, scope)
// gets a row, and the other reads of that key are counted; the count goes
// into the next row of that key. Past maxReadRows rows in a window a read
// gets no row and is counted as other, which goes into the next read row
// written. Only the keys of this window and of the last are held.
type reads struct {
	mu    sync.Mutex
	start time.Time      // the start of this window
	rows  int            // the rows given in this window
	keys  map[string]int // the keys with a row in this window: reads folded since
	carry map[string]int // the reads the last window folded, for each key's next row
	other int            // reads that got no row of their own: for the next row
}

// readRow is what one read writes: the counts its row carries.
type readRow struct {
	folded int // reads of the same key folded since its last row
	other  int // reads of any key that got no row
}

// note says whether a read with key at now gets a row, and the counts that
// row carries.
func (r *reads) note(key string, now time.Time) (readRow, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.keys == nil || now.Sub(r.start) >= readWindow || now.Before(r.start) {
		// A new window: what the last one folded is kept for one window
		// more, under its key; what it kept from the window before goes to
		// other, so no count is lost and the table stays small.
		for _, n := range r.carry {
			r.other += n
		}
		r.carry = map[string]int{}
		for k, n := range r.keys {
			if n > 0 {
				r.carry[k] = n
			}
		}
		r.keys, r.rows, r.start = map[string]int{}, 0, now
	}
	if _, ok := r.keys[key]; ok {
		r.keys[key]++
		return readRow{}, false
	}
	if r.rows >= maxReadRows {
		r.other++
		return readRow{}, false
	}
	r.rows++
	r.keys[key] = 0
	row := readRow{folded: r.carry[key], other: r.other}
	delete(r.carry, key)
	r.other = 0
	return row, true
}

// unwritten undoes the note of a row of key that was not written: its read
// was refused, so it is not counted; the counts the row carried go to the
// next row, and the next read of key tries for a row again.
func (r *reads) unwritten(key string, row readRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n, ok := r.keys[key]; ok {
		delete(r.keys, key)
		r.rows--
		r.other += n // reads of key folded meanwhile under the row that is not there
	}
	r.other += row.folded + row.other
}

// recordRead writes the audit row of a read of the log's rows by a caller
// that may be an AI agent, or counts it into a later row. accounts says
// whose rows it read: api.AccountsAll or api.AccountsOwn. The row names the
// caller, the command and the scope, never what was read. A read whose row
// cannot be written is refused, so its data is not sent.
func (s *Server) recordRead(ctx context.Context, c Call, accounts string) *out.Error {
	if !maybeAgent(c.Identity) || s.cfg.Audit == nil {
		return nil
	}
	uid := strconv.FormatUint(uint64(c.Identity.UID), 10)
	key := uid + "\x00" + c.Request.Command + "\x00" + accounts
	row, write := s.reads.note(key, s.now())
	if !write {
		return nil
	}
	who, name := authorOf(c)
	args := []store.Arg{{Name: "accounts", Value: accounts}}
	if row.folded > 0 {
		args = append(args, store.Arg{Name: "folded", Value: strconv.Itoa(row.folded)})
	}
	if row.other > 0 {
		args = append(args, store.Arg{Name: "other-reads", Value: strconv.Itoa(row.other)})
	}
	if _, err := s.cfg.Audit.Audit(ctx, store.Entry{Who: who, Account: uid, PID: c.Identity.PID, AgentName: name,
		Command: c.Request.Command, Args: args, Outcome: store.OutcomeOK}); err != nil {
		s.reads.unwritten(key, row)
		s.cfg.Log.Error("zoyyad could not record a read by an AI agent", "command", c.Request.Command)
		return out.Errf(out.LogFailed, "read the log with `zoyya service read`",
			"zoyyad cannot record this read by an AI agent in its log, so it does not answer it")
	}
	return nil
}
