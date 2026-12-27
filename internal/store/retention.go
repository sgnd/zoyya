package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// pruneBatch is how many rows one delete transaction takes, so audit rows
// wait at most one small batch.
const pruneBatch = 1000

// ErrClockBehind is the refusal to prune the audit while the clock is
// behind its newest row: the clock is wrong, so nothing is measured by it.
var ErrClockBehind = errors.New("the clock is behind the newest audit row")

// ErrClockWrong is a prune skipped because the clock looks wrong: a row is
// stamped more than ClockSlack after it, or it moved ClockSlack further than
// the time zoyyad ran. Nothing is pruned by time then.
var ErrClockWrong = errors.New("skipped, clock looks wrong")

// ClockSlack is how far the clock may be off before a prune is skipped.
const ClockSlack = 24 * time.Hour

// ErrTimeOrder matches every OrderError.
var ErrTimeOrder = errors.New("an audit row is stamped later than the rows after it")

// OrderError is the refusal to prune the audit past a row stamped later than
// the rows after it: its time is wrong, and while it is ahead it would hold
// the prune at that row without a word.
type OrderError struct {
	Seq int64
	At  string
}

func (e *OrderError) Error() string {
	return fmt.Sprintf("audit row %d is stamped %s, later than the rows after it; the audit is not pruned", e.Seq, e.At)
}

// Is makes an OrderError match ErrTimeOrder.
func (e *OrderError) Is(target error) bool { return target == ErrTimeOrder }

// PruneResult says what one Prune removed.
type PruneResult struct {
	Connections int64 `json:"connections"`
	Requests    int64 `json:"requests"`
	Traffic     int64 `json:"traffic"`
	Audit       int64 `json:"audit"`
	Bytes       int64 `json:"bytes"`    // the size of the data after it
	OverCap     bool  `json:"over_cap"` // still over the cap: what is left is audit and kept data
	// AuditFull: the audit is over its row limit after the prune, because
	// only change rows inside the year were left to remove.
	AuditFull bool `json:"audit_full"`
}

// Prune removes connections, traffic and answered questions older than the
// retention, audit rows older than the audit keep (see pruneAudit), and,
// while the data is over the size cap, the oldest connections, even inside
// the retention. Past AuditMaxRows the oldest audit rows go too, whatever
// their time and the clock (see pruneAuditSize). With the clock behind
// the newest audit row the audit is left whole and the error matches
// ErrClockBehind; with a row stamped later than the rows after it, it is
// left whole and the error is an *OrderError. The rest of the prune runs.
// With the clock looking wrong (see clockCheck) nothing is removed by time,
// only for size, and the error matches ErrClockWrong.
func (s *Store) Prune(ctx context.Context) (PruneResult, error) {
	var res PruneResult
	if s.isClosed() {
		return res, ErrClosed
	}
	now := s.opts.Now()
	// With the clock wrong nothing goes by time; the size cap still holds.
	timeErr := s.clockCheck(ctx, now)
	if timeErr != nil && !errors.Is(timeErr, ErrClockWrong) {
		return res, timeErr
	}
	if timeErr == nil {
		var err error
		if res, timeErr, err = s.pruneByTime(ctx, now); err != nil {
			return res, err
		}
	}
	n, err := s.pruneAuditSize(ctx)
	if err != nil {
		return res, err
	}
	res.Audit += n
	res.AuditFull = s.AuditFull()
	for {
		if res.Bytes, err = s.usedBytes(ctx); err != nil {
			return res, err
		}
		if res.Bytes <= s.opts.MaxBytes {
			break
		}
		n, err := s.deleteOnce(ctx, `DELETE FROM connections WHERE id IN (SELECT id FROM connections ORDER BY id LIMIT ?)`)
		if err != nil {
			return res, err
		}
		if n == 0 {
			res.OverCap = true
			break
		}
		res.Connections += n
	}
	s.stats.pruned.Add(uint64(res.Connections))
	if _, err := s.w.ExecContext(ctx, "PRAGMA incremental_vacuum"); err != nil {
		return res, err
	}
	return res, timeErr
}

// pruneByTime removes what is older than the retention and the audit keep.
// The audit's refusals come back as auditErr, the rest prunes on.
func (s *Store) pruneByTime(ctx context.Context, now time.Time) (res PruneResult, auditErr, err error) {
	cut := now.Add(-s.Retention()).UTC().Format(timeFormat)
	if res.Connections, err = s.deleteBatches(ctx,
		`DELETE FROM connections WHERE id IN (SELECT id FROM connections WHERE seen_at < ? ORDER BY id LIMIT ?)`, cut); err != nil {
		return res, nil, err
	}
	// Every bucket goes at the retention; minutes and hours sooner, since
	// the hour and the day hold the same bytes.
	for _, c := range []struct{ bucket, cut string }{
		{"", cut},
		{BucketMinute, max(cut, now.Add(-MinuteKeep).UTC().Format(timeFormat))},
		{BucketHour, max(cut, now.Add(-HourKeep).UTC().Format(timeFormat))},
	} {
		q := `DELETE FROM traffic WHERE rowid IN (SELECT rowid FROM traffic WHERE bucket_at < ? LIMIT ?)`
		if c.bucket != "" {
			q = `DELETE FROM traffic WHERE rowid IN (SELECT rowid FROM traffic WHERE bucket = '` + c.bucket + `' AND bucket_at < ? LIMIT ?)`
		}
		n, err := s.deleteBatches(ctx, q, c.cut)
		res.Traffic += n
		if err != nil {
			return res, nil, err
		}
	}
	if res.Requests, err = s.deleteBatches(ctx,
		`DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE created_at < ? AND state != 'waiting' ORDER BY id LIMIT ?)`, cut); err != nil {
		return res, nil, err
	}
	res.Audit, err = s.pruneAudit(ctx, now)
	if err != nil && !errors.Is(err, ErrClockBehind) && !errors.Is(err, ErrTimeOrder) {
		return res, nil, err
	}
	return res, err, nil
}

// clockCheck is ErrClockWrong when the clock looks wrong: the newest
// (last written) connection or audit row is stamped more than ClockSlack after now, or the
// clock moved more than ClockSlack further than the monotonic time since
// Open. A prune by time would then remove recent rows, so it is skipped.
func (s *Store) clockCheck(ctx context.Context, now time.Time) error {
	if ahead := now.Sub(s.opened.Add(s.opts.elapsed())); ahead > ClockSlack {
		return fmt.Errorf("%w: the clock moved %s further than zoyyad ran", ErrClockWrong, ahead.Round(time.Second))
	}
	for _, q := range []string{
		"SELECT seen_at FROM connections ORDER BY id DESC LIMIT 1",
		"SELECT at FROM audit WHERE " + notPrune + " ORDER BY seq DESC LIMIT 1",
	} {
		var at sql.NullString
		err := s.w.QueryRowContext(ctx, q).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		t, err := time.Parse(timeFormat, at.String)
		if err != nil {
			return fmt.Errorf("%w: a row's time %q cannot be read", ErrClockWrong, at.String)
		}
		if t.Sub(now) > ClockSlack {
			return fmt.Errorf("%w: a row is stamped %s, the clock says %s", ErrClockWrong, at.String, now.UTC().Format(timeFormat))
		}
	}
	return nil
}

// Retention is how long Prune keeps connections and questions now.
func (s *Store) Retention() time.Duration { return time.Duration(s.retention.Load()) }

// SetRetention changes how long the next Prune keeps connections and
// questions: 0 means DefaultRetention; more than MaxRetention or less than
// 0 is refused and changes nothing.
func (s *Store) SetRetention(d time.Duration) error {
	if d < 0 || d > MaxRetention {
		return fmt.Errorf("retention %v is outside 0 to %v", d, MaxRetention)
	}
	if d == 0 {
		d = DefaultRetention
	}
	s.retention.Store(int64(d))
	return nil
}

// PruneEvery is how often RunPrune prunes.
const PruneEvery = 5 * time.Minute

// PruneState is what the last Prune of RunPrune did.
type PruneState struct {
	At     time.Time   // zero: none ran yet
	Result PruneResult // what it removed
	Err    error       // nil: it ran to its end
	SizeAt time.Time   // the last prune of the audit for size; zero: none since Open
}

// AuditFull says the last prune left the audit over its row limit: zoyyad
// then writes no read rows, only counts them.
func (s *Store) AuditFull() bool { return s.full.Load() }

// LastSizePrune is the time of the last prune of the audit for size; zero:
// none since Open.
func (s *Store) LastSizePrune() time.Time {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return s.sizeAt
}

// RunPrune prunes at once and then every interval until ctx ends, with the
// retention retention gives before each prune (see SetRetention; a value it
// refuses keeps the one before). It returns when ctx ends; LastPrune says
// what the last prune did.
func (s *Store) RunPrune(ctx context.Context, interval time.Duration, retention func() time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var setErr error
		if retention != nil {
			setErr = s.SetRetention(retention())
		}
		res, err := s.Prune(ctx)
		if ctx.Err() != nil {
			return
		}
		s.warnClock(err)
		s.setLastPrune(PruneState{At: s.opts.Now(), Result: res, Err: errors.Join(setErr, err), SizeAt: s.LastSizePrune()})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// warnClock writes one line when prunes start to skip for the clock, and
// one when they prune again.
func (s *Store) warnClock(err error) {
	wrong := errors.Is(err, ErrClockWrong)
	s.pmu.Lock()
	changed := wrong != s.skipping
	s.skipping = wrong
	s.pmu.Unlock()
	if !changed || s.opts.Warn == nil {
		return
	}
	if wrong {
		s.opts.Warn("log prune: " + err.Error() + "; nothing is removed by time until the clock is right and zoyyad restarts")
		return
	}
	s.opts.Warn("log prune: resumed, the clock looks right again")
}

func (s *Store) setLastPrune(p PruneState) {
	s.pmu.Lock()
	s.last = p
	s.pmu.Unlock()
}

// LastPrune says what the last prune of RunPrune did.
func (s *Store) LastPrune() PruneState {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return s.last
}

// deleteBatches runs a delete that takes (cut, limit) until it removes
// nothing, one transaction per batch.
func (s *Store) deleteBatches(ctx context.Context, q, cut string) (int64, error) {
	var total int64
	for {
		res, err := s.w.ExecContext(ctx, q, cut, pruneBatch)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < pruneBatch {
			return total, nil
		}
	}
}

func (s *Store) deleteOnce(ctx context.Context, q string) (int64, error) {
	res, err := s.w.ExecContext(ctx, q, pruneBatch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// usedBytes is the size of the pages in use.
func (s *Store) usedBytes(ctx context.Context) (int64, error) {
	var pages, free, size int64
	if err := s.w.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		return 0, err
	}
	if err := s.w.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&free); err != nil {
		return 0, err
	}
	if err := s.w.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
		return 0, err
	}
	return (pages - free) * size, nil
}

// CommandPrune is the command of the daemon's row that records a prune of
// the audit.
const CommandPrune = "audit prune"

// notPrune leaves out the audit's own prune rows: their time is the clock's
// at the prune, which may be the wrong clock, so they never measure the keep.
const notPrune = `NOT (who = 'daemon' AND command = 'audit prune')`

// pruneAudit removes, from the oldest end, the audit rows older than the
// audit keep, measured back from the time of the newest row that is not a
// prune row, and always keeps the newest
// AuditKeepRows rows that are not prune rows: a clock set ahead, alone or
// over many prunes, does not make the last year's rows old. A clock behind
// that row is refused, and so is a row stamped later than the rows after it,
// which would hold the prune at that row without a word. pruneAuditTo
// removes them.
func (s *Store) pruneAudit(ctx context.Context, now time.Time) (int64, error) {
	s.amu.Lock()
	defer s.amu.Unlock()
	if s.closed.Load() {
		return 0, ErrClosed
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	var seq int64
	var at string
	err = tx.QueryRowContext(ctx, "SELECT seq, at FROM audit WHERE "+notPrune+" ORDER BY seq DESC LIMIT 1").Scan(&seq, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	newest, err := time.Parse(timeFormat, at)
	if err != nil {
		return 0, &ChainError{Seq: seq, Why: "its time cannot be read"}
	}
	if now.Before(newest) {
		return 0, fmt.Errorf("%w: the clock says %s, the newest row %s", ErrClockBehind, now.UTC().Format(timeFormat), at)
	}
	// The clock is at or after the newest row, so the newest row's time is
	// the stricter of the two to measure the keep from.
	cut := newest.Add(-s.opts.AuditKeep).Format(timeFormat)
	var keep int64
	if err := tx.QueryRowContext(ctx, "SELECT min(seq) FROM audit WHERE at >= ? AND "+notPrune, cut).Scan(&keep); err != nil {
		return 0, err
	}
	// A row kept with older rows after it is stamped ahead of them.
	var older int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit WHERE seq > ? AND at < ? AND "+notPrune,
		keep, cut).Scan(&older); err != nil {
		return 0, err
	}
	if older > 0 {
		var kat string
		if err := tx.QueryRowContext(ctx, "SELECT at FROM audit WHERE seq = ?", keep).Scan(&kat); err != nil {
			return 0, err
		}
		return 0, &OrderError{Seq: keep, At: kat}
	}
	// The newest keepRows rows stay whatever their time, so a row stamped
	// far ahead cannot make the rest old.
	var floor sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT min(seq) FROM (SELECT seq FROM audit WHERE "+notPrune+
		" ORDER BY seq DESC LIMIT ?)", s.opts.keepRows).Scan(&floor); err != nil {
		return 0, err
	}
	if floor.Valid && floor.Int64 < keep {
		keep = floor.Int64
	}
	return s.pruneAuditTo(ctx, tx, keep-1, "") // the newest row is never old: keep is a row
}

// pruneAuditSize, when the audit holds more than maxAuditRows, removes the
// oldest rows down to auditAfterSize, whatever their time and the clock, so
// the audit stays bounded and `audit check` fast. Its prune row says
// reason "size".
func (s *Store) pruneAuditSize(ctx context.Context) (int64, error) {
	s.amu.Lock()
	defer s.amu.Unlock()
	if s.closed.Load() {
		return 0, ErrClosed
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	var over int64
	err = tx.QueryRowContext(ctx, "SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?", s.opts.MaxAuditRows).Scan(&over)
	if errors.Is(err, sql.ErrNoRows) {
		s.full.Store(false)
		s.heavy.Store(nil)
		return 0, nil // at the limit or under it
	}
	if err != nil {
		return 0, err
	}
	// Down to auditAfterSize rows with the prune row, so the next prune
	// for size comes after a tenth of the limit, not at every prune.
	var end int64
	if err := tx.QueryRowContext(ctx, "SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?",
		s.auditAfterSize()-1).Scan(&end); err != nil {
		return 0, err
	}
	// Never past a change row inside the year: read rows, which any
	// account can cause, must not push out the record of changes.
	keep, err := s.oldestKeptChange(ctx, tx)
	if err != nil {
		return 0, err
	}
	full := keep > 0 && keep <= end
	heavy := map[string]bool{}
	if full {
		end = keep - 1
		// Counted before the prune removes the oldest reads: an account
		// past its share now stays heavy until the audit has room.
		if heavy, err = s.countHeavy(ctx, tx); err != nil {
			return 0, err
		}
	}
	n, err := s.pruneAuditTo(ctx, tx, end, "size")
	if err != nil {
		return 0, err
	}
	s.full.Store(full)
	s.heavy.Store(&heavy)
	return n, nil
}

// readRows picks the audit rows of reads by AI agents, and the rows that
// carry their counts at a stop (daemon.CommandAgentReads).
const readRows = `command IN ('connection list', 'connection show', 'audit list', 'agent reads')`

// oldestKeptChange is the first change row (not a read row, not a prune
// row) inside the audit keep, measured back from the newest row that is not
// a prune row, as pruneAudit measures it; 0: none.
func (s *Store) oldestKeptChange(ctx context.Context, tx *sql.Tx) (int64, error) {
	var at string
	err := tx.QueryRowContext(ctx, "SELECT at FROM audit WHERE "+notPrune+" ORDER BY seq DESC LIMIT 1").Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	newest, err := time.Parse(timeFormat, at)
	if err != nil {
		return 0, err
	}
	cut := newest.Add(-s.opts.AuditKeep).Format(timeFormat)
	var seq sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT min(seq) FROM audit WHERE at >= ? AND "+notPrune+" AND NOT ("+readRows+")",
		cut).Scan(&seq); err != nil {
		return 0, err
	}
	return seq.Int64, nil
}

// auditAfterSize is how many rows a prune for size leaves, its own row
// among them: nine tenths of the limit.
func (s *Store) auditAfterSize() int64 {
	return max(1, s.opts.MaxAuditRows-s.opts.MaxAuditRows/10)
}

// pruneAuditTo removes the audit rows up to end inside tx and commits it.
// In the same transaction it first appends a row of the daemon that names
// the rows it removes, the hash of the last one and, when given, the
// reason, so the start of the chain is explained inside the chain; then it
// records the last one in meta as the start of the chain. The caller holds
// amu.
func (s *Store) pruneAuditTo(ctx context.Context, tx *sql.Tx, end int64, reason string) (int64, error) {
	from, err := getMeta(ctx, tx, metaPrunedTo)
	if err != nil {
		return 0, err
	}
	if end <= from.Seq {
		return 0, nil
	}
	last := Head{Seq: end}
	if err := tx.QueryRowContext(ctx, "SELECT hash FROM audit WHERE seq = ?", end).Scan(&last.Hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, &ChainError{Seq: end, Why: "the row to prune to is missing"}
		}
		return 0, err
	}
	args := []Arg{
		{Name: "from", Value: strconv.FormatInt(from.Seq+1, 10)},
		{Name: "to", Value: strconv.FormatInt(end, 10)},
		{Name: "hash", Value: last.Hash},
	}
	if reason != "" {
		args = append(args, Arg{Name: "reason", Value: reason})
	}
	mark, err := Entry{Who: WhoDaemon, Command: CommandPrune, Outcome: OutcomeOK, Args: args}.row()
	if err != nil {
		return 0, err
	}
	h, err := s.insertRow(ctx, tx, mark)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM audit WHERE seq <= ?", end)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := setMeta(ctx, tx, metaPrunedTo, last); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.moveHeadLocked(h)
	if reason == "size" {
		s.pmu.Lock()
		s.sizeAt = s.opts.Now()
		s.pmu.Unlock()
	}
	if reason == "size" && s.opts.Warn != nil {
		s.opts.Warn(fmt.Sprintf("audit over %d rows: rows %d to %d pruned, named in row %d", s.opts.MaxAuditRows, from.Seq+1, end, h.Seq))
	}
	return n, nil
}

// readShares is how many shares of the row limit the read rows of the
// accounts are counted in: one account's share is MaxAuditRows/readShares.
const readShares = 20

// ReadHeavy says that the audit is full and account has more read rows than
// its share of the limit, as the last prune counted them. zoyyad then
// writes that account's reads as one summary row a day.
func (s *Store) ReadHeavy(account string) bool {
	m := s.heavy.Load()
	return m != nil && (*m)[account]
}

// countHeavy finds the accounts over their share of read rows.
func (s *Store) countHeavy(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, "SELECT account FROM audit WHERE "+readRows+
		" GROUP BY account HAVING count(*) > ?", s.opts.MaxAuditRows/readShares)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		m[a] = true
	}
	return m, rows.Err()
}
