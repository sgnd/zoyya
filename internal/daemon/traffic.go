package daemon

import (
	"context"
	"strconv"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// trafficWriteTime bounds one write of byte counts, well inside the
// sensor's read interval.
const trafficWriteTime = 10 * time.Second

// trafficKey is one account and program identity of the log.
type trafficKey struct {
	account, path, hash string
}

// Traffic writes the byte counts of one read of the sensor into the log,
// summed per account and program first, as the connection rows name them
// (sensor.TrafficSink). It runs on the sensor's traffic goroutine, never on
// the decision path; a write that fails loses that read's bytes, which
// the log's stats do not count.
func (o *Observer) Traffic(ts []sensor.Traffic) {
	if o.Log == nil || len(ts) == 0 {
		return
	}
	at := make(map[trafficKey]int) // the place of each key's row in rows
	var rows []store.Traffic
	for _, t := range ts {
		k := trafficKey{account: strconv.FormatUint(uint64(t.UID), 10), path: t.Program.Display(t.Comm), hash: t.Program.Hash}
		i, ok := at[k]
		if !ok {
			i = len(rows)
			at[k] = i
			rows = append(rows, store.Traffic{At: t.At, Account: k.account, Program: store.Program{Path: k.path, SHA256: k.hash}})
		}
		rows[i].Up, rows[i].Down = addBytes(rows[i].Up, t.Up), addBytes(rows[i].Down, t.Down)
	}
	ctx, cancel := context.WithTimeout(context.Background(), trafficWriteTime)
	defer cancel()
	for len(rows) > 0 {
		n := min(len(rows), trafficBatch)
		_ = o.Log.AddTraffic(ctx, rows[:n]) // bytes only: nothing on the network depends on them
		rows = rows[n:]
	}
}

// Silent counts, on the row of each UDP socket's connect, one connect that
// sent nothing (sensor.SilentSink), so the row can show an address check.
// It runs on the sensor's traffic goroutine; a write that fails leaves the
// rows unmarked, which claims nothing.
func (o *Observer) Silent(cookies []uint64) {
	if o.Log == nil || len(cookies) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), trafficWriteTime)
	defer cancel()
	_ = o.Log.Silent(ctx, cookies) // a mark only: nothing on the network depends on it
}

// trafficBatch is the most rows one write takes; a read of the whole bytes
// map makes a few such writes.
const trafficBatch = 1024

// addBytes is a + b, held at its most.
func addBytes(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

// trafficQuery checks the arguments of `connection traffic list` and makes
// the query of the log from them.
func trafficQuery(a api.TrafficListArgs) (store.TrafficQuery, *out.Error) {
	q := store.TrafficQuery{ByProgram: a.Group == store.GroupProgram, Offset: a.Offset, Limit: a.Limit}
	for _, w := range []struct {
		name, value string
		to          *time.Time
	}{{"since", a.Since, &q.Since}, {"until", a.Until, &q.Until}} {
		if w.value == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, w.value)
		if err != nil {
			return q, out.Usage("--%s must be a time in RFC 3339 when it reaches zoyyad", w.name)
		}
		*w.to = t
	}
	switch {
	case a.Group != "" && a.Group != store.GroupProgram:
		return q, out.Usage("the grouping of traffic must be program")
	case !q.Since.IsZero() && !q.Until.IsZero() && q.Until.Before(q.Since):
		return q, out.Usage("--until is before --since")
	case a.Limit < 0 || a.Limit > store.MaxConnectionPage:
		return q, out.Usage("the limit of one answer is 1 to %d", store.MaxConnectionPage)
	case a.Offset < 0:
		return q, out.Usage("an offset is negative")
	}
	return q, nil
}

// connectionTraffic answers `connection traffic list`: one page of the
// bytes the caller may read, per time unit or per program, read with the
// same limits as `connection list` (connectionReader) and recorded as a
// read the same way.
func (s *Server) connectionTraffic(ctx context.Context, c Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	var a api.TrafficListArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	q, oe := trafficQuery(a)
	if oe != nil {
		return nil, oe
	}
	account, oe := s.connectionReader(ctx, c.Identity)
	if oe != nil {
		return nil, oe
	}
	q.Account = account
	page, err := s.cfg.Audit.TrafficRows(ctx, q)
	if err != nil {
		return nil, logFailed()
	}
	d := api.TrafficListData{Accounts: accountsWord(account), Unit: page.Bucket, Group: a.Group, Rows: []api.TrafficRow{}}
	for _, r := range page.Rows {
		row := api.TrafficRow{UpBytes: r.Up, DownBytes: r.Down}
		if q.ByProgram {
			row.Program = r.Key
		} else {
			row.At = r.Key
		}
		d.Rows = append(d.Rows, row)
	}
	var cut bool
	d.Rows, cut = withinBytes(d.Rows)
	d.More = page.More || cut
	if oe := s.recordRead(ctx, c, d.Accounts); oe != nil {
		return nil, oe
	}
	return d, nil
}
