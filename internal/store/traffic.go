package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// The buckets of the traffic table. Each count goes into the bucket of its
// minute, of its hour and of its day at once, so no bucket is ever rolled
// up from another; a prune keeps the minutes MinuteKeep, the hours
// HourKeep, and the days the retention.
const (
	BucketMinute = "minute"
	BucketHour   = "hour"
	BucketDay    = "day"
)

// MinuteKeep and HourKeep are how long the minute and the hour buckets are
// kept, within the retention: after them a reader gets the hour, then the
// day.
const (
	MinuteKeep = 24 * time.Hour
	HourKeep   = 7 * 24 * time.Hour
)

// Traffic is the bytes the sockets of one account and program sent and
// received around one time.
type Traffic struct {
	At       time.Time
	Account  string // uid
	Program  Program
	Up, Down uint64
}

// ErrTrafficInvalid is the refusal of a batch with a row that has no
// program or no account: such a row would read as nobody's.
var ErrTrafficInvalid = errors.New("a traffic row has no program or no account")

// trafficBatchMax bounds the rows one AddTraffic takes, so the writer
// connection is held a short time.
const trafficBatchMax = 4096

// AddTraffic adds the bytes of rows to their minute, hour and day buckets,
// in one transaction: all of them or none. Rows of one account, program
// and bucket add up. A count past what SQLite holds is held at its most.
// It refuses a batch over trafficBatchMax rows, and one with a row that
// fails ErrTrafficInvalid. It is safe to call while connection rows are
// written: the writer connection takes one at a time.
func (s *Store) AddTraffic(ctx context.Context, rows []Traffic) error {
	if s.isClosed() {
		return ErrClosed
	}
	if len(rows) > trafficBatchMax {
		return fmt.Errorf("%d traffic rows in one batch, at most %d", len(rows), trafficBatchMax)
	}
	for _, r := range rows {
		if r.Program.Path == "" || r.Account == "" {
			return ErrTrafficInvalid
		}
	}
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	now := s.now()
	for _, r := range rows {
		pid, err := programID(ctx, tx, r.Program, now)
		if err != nil {
			return err
		}
		at := r.At
		if at.IsZero() {
			at = s.opts.Now()
		}
		at = at.UTC()
		up, down := clampBytes(r.Up), clampBytes(r.Down)
		account := clean(r.Account, MaxShort)
		for _, b := range []struct{ name, at string }{
			{BucketMinute, at.Truncate(time.Minute).Format(timeFormat)},
			{BucketHour, at.Truncate(time.Hour).Format(timeFormat)},
			{BucketDay, time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC).Format(timeFormat)},
		} {
			// min(a + b, max) in SQL would overflow first: the sum is held
			// below MaxInt64 by comparing before adding.
			if _, err := tx.ExecContext(ctx, `INSERT INTO traffic (bucket_at, bucket, account, program_id, up_bytes, down_bytes)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (bucket, bucket_at, account, program_id) DO UPDATE SET
				up_bytes = CASE WHEN up_bytes > ? - excluded.up_bytes THEN ? ELSE up_bytes + excluded.up_bytes END,
				down_bytes = CASE WHEN down_bytes > ? - excluded.down_bytes THEN ? ELSE down_bytes + excluded.down_bytes END`,
				b.at, b.name, account, pid, up, down,
				int64(math.MaxInt64), int64(math.MaxInt64), int64(math.MaxInt64), int64(math.MaxInt64)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// clampBytes is n as SQLite holds it: at most MaxInt64.
func clampBytes(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}

// The reading of traffic rows.

// TrafficQuery chooses traffic rows.
type TrafficQuery struct {
	Account string    // "": every account
	Since   time.Time // zero: from the first row
	Until   time.Time // zero: to the last row; a bucket at Until is left out
	// Bucket is the bucket read: BucketMinute, BucketHour or BucketDay;
	// "" picks one by Since (BucketFor).
	Bucket string
	// ByProgram sums the range per program instead of per bucket.
	ByProgram bool
	Offset    int // the rows to skip, for the next page
	Limit     int // 1 to MaxConnectionPage; 0 means MaxConnectionPage
}

// MinuteSpan is the longest range back from now that BucketFor reads in
// minutes: at most 180 of them.
const MinuteSpan = 3 * time.Hour

// BucketFor is the bucket a range from since on is read in: minutes for
// the last MinuteSpan, hours for the last HourKeep, days before, so an
// answer holds a few hundred rows at most and every bucket read is kept.
func BucketFor(since, now time.Time) string {
	switch {
	case !since.IsZero() && !since.Before(now.Add(-MinuteSpan)):
		return BucketMinute
	case !since.IsZero() && !since.Before(now.Add(-HourKeep)):
		return BucketHour
	}
	return BucketDay
}

// TrafficRow is the bytes of one bucket, or of one program over the range.
type TrafficRow struct {
	Key  string // the bucket's time (UTC, RFC 3339), or the program
	Up   int64
	Down int64
}

// TrafficPage is one answer of TrafficRows.
type TrafficPage struct {
	Bucket string // the bucket read
	Rows   []TrafficRow
	More   bool // rows past this page match too
}

func (q TrafficQuery) check(now time.Time) (TrafficQuery, error) {
	switch {
	case q.Limit < 0 || q.Limit > MaxConnectionPage:
		return q, fmt.Errorf("limit %d is outside 0 to %d", q.Limit, MaxConnectionPage)
	case q.Offset < 0:
		return q, errors.New("the offset is negative")
	case !q.Since.IsZero() && !q.Until.IsZero() && q.Until.Before(q.Since):
		return q, errors.New("until is before since")
	}
	switch q.Bucket {
	case "":
		q.Bucket = BucketFor(q.Since, now)
	case BucketMinute, BucketHour, BucketDay:
	default:
		return q, fmt.Errorf("unknown bucket %q", clean(q.Bucket, MaxShort))
	}
	if q.Limit == 0 {
		q.Limit = MaxConnectionPage
	}
	return q, nil
}

// TrafficRows sums the bytes q chooses per bucket, the oldest first, or
// with ByProgram per program, the most bytes first, then by program: the
// page after q.Offset rows, at most q.Limit of them and MaxPageBytes of
// text. A bucket counts when it starts at Since or after, and before
// Until.
func (s *Store) TrafficRows(ctx context.Context, q TrafficQuery) (TrafficPage, error) {
	q, err := q.check(s.opts.Now())
	if err != nil {
		return TrafficPage{}, err
	}
	w := " WHERE t.bucket = ?"
	args := []any{q.Bucket}
	if q.Account != "" {
		w += " AND t.account = ?"
		args = append(args, q.Account)
	}
	if !q.Since.IsZero() {
		w += " AND t.bucket_at >= ?"
		args = append(args, q.Since.UTC().Format(timeFormat))
	}
	if !q.Until.IsZero() {
		w += " AND t.bucket_at < ?"
		args = append(args, q.Until.UTC().Format(timeFormat))
	}
	// SQLite's sum fails on an overflow rather than wrap: past 8 EiB in one
	// range the read fails, it never gives a wrong count.
	query := "SELECT t.bucket_at, sum(t.up_bytes), sum(t.down_bytes) FROM traffic t" + w + " GROUP BY 1 ORDER BY 1"
	if q.ByProgram {
		query = "SELECT p.path, sum(t.up_bytes), sum(t.down_bytes) FROM traffic t JOIN programs p ON p.id = t.program_id" + w +
			" GROUP BY 1 ORDER BY sum(t.up_bytes) + sum(t.down_bytes) DESC, 1"
	}
	page := TrafficPage{Bucket: q.Bucket}
	err = s.readTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query+" LIMIT ? OFFSET ?", append(args, q.Limit+1, q.Offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		size := 0
		for rows.Next() {
			if len(page.Rows) == q.Limit || size >= MaxPageBytes {
				page.More = true
				break
			}
			var r TrafficRow
			if err := rows.Scan(&r.Key, &r.Up, &r.Down); err != nil {
				return err
			}
			page.Rows = append(page.Rows, r)
			size += 64 + len(r.Key)
		}
		return rows.Err()
	})
	if err != nil {
		return TrafficPage{}, err
	}
	return page, nil
}
