package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Program is one program identity.
type Program struct {
	Path   string
	Ident  string // signer id or bundle id
	SHA256 string
	Signer string
	Signed bool
}

// Connection is one connection the sensor saw and the verdict on it.
type Connection struct {
	SeenAt     time.Time
	Account    string // uid or SID
	Program    Program
	Via        *Program // the program it went through, if any
	Parents    []string // the program paths above it, nearest first
	Direction  string   // out, in
	Host       string
	HostSource string // dns (a name zoyyad confirmed with its own lookup), unconfirmed, flow, unknown
	IP         string
	Port       uint16
	Protocol   string
	Verdict    string // allow, deny, ask, held
	DecidedBy  string // rule, mode, list, fail
	RuleOrigin string
	RuleNumber int // 0: none
	Mode       string
}

// Stats count what became of the connection rows.
type Stats struct {
	Written uint64 `json:"written"`
	Dropped uint64 `json:"dropped"` // the queue was full, or the log was closed
	Invalid uint64 `json:"invalid"` // a field outside its list of values
	Failed  uint64 `json:"failed"`  // the disk refused the batch
}

// Stats returns the counts so far.
func (s *Store) Stats() Stats {
	return Stats{Written: s.stats.written.Load(), Dropped: s.stats.dropped.Load(),
		Invalid: s.stats.invalid.Load(), Failed: s.stats.failed.Load()}
}

// Observe queues one connection row. It never blocks: when the queue is
// full, or the log is closed, the row is dropped and counted.
func (s *Store) Observe(c Connection) {
	s.qmu.RLock()
	defer s.qmu.RUnlock()
	if s.qclosed {
		s.stats.dropped.Add(1)
		return
	}
	select {
	case s.queue <- c:
	default:
		s.stats.dropped.Add(1)
	}
}

// batchMax is the most rows one write transaction takes.
const batchMax = 256

// flushTimeout bounds one batch write while the store runs. At close, Close
// bounds the whole drain (CloseWait).
const flushTimeout = 30 * time.Second

// flushLoop owns the reading end of the queue. It writes rows in batches
// until quit closes, then writes what is left and closes flushed.
func (s *Store) flushLoop() {
	defer close(s.flushed)
	batch := make([]Connection, 0, batchMax)
	for {
		select {
		case c := <-s.queue:
			batch = append(batch[:0], c)
			batch = s.fill(batch)
			if s.opts.beforeFlush != nil {
				s.opts.beforeFlush()
			}
			s.writeBatch(batch)
		case <-s.quit:
			// Observe sends nothing after quit closes, so this ends.
			for {
				batch = s.fill(batch[:0])
				if len(batch) == 0 {
					return
				}
				s.writeBatch(batch)
			}
		}
	}
}

// fill adds the rows that are already waiting, up to batchMax.
func (s *Store) fill(batch []Connection) []Connection {
	for len(batch) < batchMax {
		select {
		case c := <-s.queue:
			batch = append(batch, c)
		default:
			return batch
		}
	}
	return batch
}

func (s *Store) writeBatch(batch []Connection) {
	ctx, cancel := context.WithTimeout(s.writes, flushTimeout)
	defer cancel()
	valid := batch[:0:0]
	for _, c := range batch {
		if c.valid() {
			valid = append(valid, c)
		} else {
			s.stats.invalid.Add(1)
		}
	}
	if len(valid) == 0 {
		return
	}
	if err := s.insertConnections(ctx, valid); err != nil {
		s.stats.failed.Add(uint64(len(valid)))
		return
	}
	s.stats.written.Add(uint64(len(valid)))
}

func oneOf(v string, set ...string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

func (c Connection) valid() bool {
	return c.Program.Path != "" && oneOf(c.Direction, "out", "in") &&
		oneOf(c.HostSource, "dns", "unconfirmed", "flow", "unknown") && oneOf(c.Verdict, "allow", "deny", "ask", "held") &&
		oneOf(c.DecidedBy, "rule", "mode", "list", "fail") && c.RuleNumber >= 0
}

// parentsJSON is the list of parents, at most MaxParents and MaxArgs bytes.
func parentsJSON(ps []string) string {
	if len(ps) > MaxParents {
		ps = ps[:MaxParents]
	}
	list := make([]string, 0, len(ps))
	size := 2
	for _, p := range ps {
		p = clean(p, MaxPath)
		if size+len(p)+3 > MaxArgs {
			break
		}
		size += len(p) + 3
		list = append(list, p)
	}
	b, _ := json.Marshal(list) // strings only: never fails
	return string(b)
}

// insertConnections writes one batch. Only flushLoop calls it, and the
// database stays open until flushLoop ends.
func (s *Store) insertConnections(ctx context.Context, batch []Connection) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	now := s.now()
	for _, c := range batch {
		pid, err := programID(ctx, tx, c.Program, now)
		if err != nil {
			return err
		}
		var via, rule any
		if c.Via != nil && c.Via.Path != "" {
			if via, err = programID(ctx, tx, *c.Via, now); err != nil {
				return err
			}
		}
		if c.RuleNumber > 0 {
			rule = c.RuleNumber
		}
		seen := c.SeenAt
		if seen.IsZero() {
			seen = s.opts.Now()
		}
		at := seen.UTC().Format(timeFormat)
		if _, err := tx.ExecContext(ctx, `INSERT INTO connections (seen_at, last_seen_at, account,
			program_id, via_program_id, parents, direction, host, host_source, ip, port, protocol,
			verdict, decided_by, rule_origin, rule_number, mode)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			at, at, clean(c.Account, MaxShort), pid, via, parentsJSON(c.Parents), c.Direction,
			clean(c.Host, MaxHost), c.HostSource, clean(c.IP, MaxShort), int(c.Port),
			clean(c.Protocol, MaxShort), c.Verdict, c.DecidedBy, clean(c.RuleOrigin, MaxShort), rule,
			clean(c.Mode, MaxShort)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// programID returns the id of a program identity, made when it is new.
func programID(ctx context.Context, tx *sql.Tx, p Program, now string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO programs (path, ident, sha256, signer, signed, first_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (path, ident, sha256) DO UPDATE SET path = excluded.path
		RETURNING id`, clean(p.Path, MaxPath), clean(p.Ident, MaxShort), clean(p.SHA256, MaxShort),
		clean(p.Signer, MaxShort), p.Signed, now).Scan(&id)
	return id, err
}
