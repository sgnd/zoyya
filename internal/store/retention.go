package store

import (
	"context"
	"database/sql"
	"errors"
)

// pruneBatch is how many rows one delete transaction takes, so audit rows
// wait at most one small batch.
const pruneBatch = 1000

// PruneResult says what one Prune removed.
type PruneResult struct {
	Connections int64 `json:"connections"`
	Requests    int64 `json:"requests"`
	Traffic     int64 `json:"traffic"`
	Audit       int64 `json:"audit"`
	Bytes       int64 `json:"bytes"`    // the size of the data after it
	OverCap     bool  `json:"over_cap"` // still over the cap: what is left is audit and kept data
}

// Prune removes connections, traffic and answered questions older than the
// retention, audit rows older than the audit keep (from the oldest end
// only, keeping the last pruned row's number and hash in meta), and, while
// the data is over the size cap, the oldest connections, even inside the
// retention. The audit is never removed for size.
func (s *Store) Prune(ctx context.Context) (PruneResult, error) {
	var res PruneResult
	if s.isClosed() {
		return res, ErrClosed
	}
	now := s.opts.Now()
	cut := now.Add(-s.opts.Retention).UTC().Format(timeFormat)
	var err error
	if res.Connections, err = s.deleteBatches(ctx,
		`DELETE FROM connections WHERE id IN (SELECT id FROM connections WHERE seen_at < ? ORDER BY id LIMIT ?)`, cut); err != nil {
		return res, err
	}
	if res.Traffic, err = s.deleteBatches(ctx,
		`DELETE FROM traffic WHERE rowid IN (SELECT rowid FROM traffic WHERE bucket_at < ? LIMIT ?)`, cut); err != nil {
		return res, err
	}
	if res.Requests, err = s.deleteBatches(ctx,
		`DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE created_at < ? AND state != 'waiting' ORDER BY id LIMIT ?)`, cut); err != nil {
		return res, err
	}
	if res.Audit, err = s.pruneAudit(ctx, now.Add(-s.opts.AuditKeep).UTC().Format(timeFormat)); err != nil {
		return res, err
	}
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
	if _, err := s.w.ExecContext(ctx, "PRAGMA incremental_vacuum"); err != nil {
		return res, err
	}
	return res, nil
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

// pruneAudit removes the audit rows before the first row at or after cut,
// and records the last removed row as the new start of the chain, in one
// transaction.
func (s *Store) pruneAudit(ctx context.Context, cut string) (int64, error) {
	s.amu.Lock()
	defer s.amu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	var keep sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT min(seq) FROM audit WHERE at >= ?", cut).Scan(&keep); err != nil {
		return 0, err
	}
	end := s.head.Seq // every row is old
	if keep.Valid {
		end = keep.Int64 - 1
	}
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
	return n, tx.Commit()
}
