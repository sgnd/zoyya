package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"modernc.org/sqlite"

	"github.com/sgnd/zoyya/internal/rules"
)

// Program is one program identity.
type Program struct {
	Path   string
	Ident  string // signer id or bundle id
	SHA256 string
	Signer string
	// Signature is the state the rule engine reads, so the row's signed
	// column and the decision cannot disagree. Only SignatureValid is signed.
	Signature rules.Signature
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
	// Count is how many connections the row stands for, seen from SeenAt
	// to LastSeenAt: a summary of many flows that are not each logged.
	// 0 or 1: one connection, at SeenAt. A row with a count is never
	// folded into, nor folds into another.
	Count      uint64
	LastSeenAt time.Time
	// Socket is the cookie of the socket of a UDP connect, so that Silent
	// can count it on the row; 0: none. It is not written.
	Socket uint64
}

// Stats count what became of the connection rows.
type Stats struct {
	Written uint64 `json:"written"`
	Dropped uint64 `json:"dropped"` // the queue was full, or the log was closed
	Invalid uint64 `json:"invalid"` // a field outside its list of values
	Failed  uint64 `json:"failed"`  // the disk refused the batch
	Folded  uint64 `json:"folded"`  // written as a repeat of a row before it
	Pruned  uint64 `json:"pruned"`  // removed by Prune for age or size
}

// Stats returns the counts so far.
func (s *Store) Stats() Stats {
	return Stats{Written: s.stats.written.Load(), Dropped: s.stats.dropped.Load(),
		Invalid: s.stats.invalid.Load(), Failed: s.stats.failed.Load(),
		Folded: s.stats.folded.Load(), Pruned: s.stats.pruned.Load()}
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
	folded, err := s.insertConnections(ctx, valid)
	if err != nil {
		s.stats.failed.Add(uint64(len(valid)))
		return
	}
	s.stats.written.Add(uint64(len(valid)))
	s.stats.folded.Add(uint64(folded))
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

// FoldWindow is how long after a connection row the same connection again
// is counted on that row (repeat_count, last_seen_at) instead of a row of
// its own, so a program that connects over and over fills the log slowly.
const FoldWindow = time.Minute

// foldMax bounds the rows the writer remembers to fold into.
const foldMax = 4096

// foldKey is every field of a connection row but its times.
type foldKey struct {
	account, parents, direction, host, hostSource, ip, protocol, verdict, decidedBy, ruleOrigin, mode string
	program, via                                                                                      int64 // via 0: none
	port, rule                                                                                        int   // rule 0: none
}

// foldRow is a row the writer may fold into: its id and its first time.
type foldRow struct {
	id int64
	at time.Time
}

// foldInto returns the row a connection of key seen at seen folds into.
// Only flushLoop calls it.
func (s *Store) foldInto(key foldKey, seen time.Time) (foldRow, bool) {
	r, ok := s.folds[key]
	if !ok || seen.Before(r.at) || seen.Sub(r.at) > FoldWindow {
		return foldRow{}, false
	}
	return r, true
}

// remember keeps the row a connection of key was written to; when the
// table is full it first forgets the rows that cannot take a fold any more
// at seen, and all of them when that frees nothing.
func (s *Store) remember(key foldKey, r foldRow) {
	if s.folds == nil || len(s.folds) >= foldMax {
		if s.folds == nil {
			s.folds = make(map[foldKey]foldRow)
		}
		for k, old := range s.folds {
			if r.at.Sub(old.at) > FoldWindow {
				delete(s.folds, k)
			}
		}
		if len(s.folds) >= foldMax {
			clear(s.folds)
		}
	}
	s.folds[key] = r
}

// insertConnections writes one batch and returns how many of its rows were
// folded into a row before them. Only flushLoop calls it, and the database
// stays open until flushLoop ends.
func (s *Store) insertConnections(ctx context.Context, batch []Connection) (folded int, err error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = tx.Rollback() // after Commit it does nothing
		if err != nil {
			// The rows of this batch are not on disk: forget them all.
			clear(s.folds)
		}
	}()
	// The links of the batch's sockets to their rows count only once the
	// rows are on disk: a rolled-back id is given to the next row.
	type link struct {
		socket uint64
		id     int64
	}
	var links []link
	now := s.now()
	for _, c := range batch {
		pid, err := programID(ctx, tx, c.Program, now)
		if err != nil {
			return 0, err
		}
		var via int64
		if c.Via != nil && c.Via.Path != "" {
			if via, err = programID(ctx, tx, *c.Via, now); err != nil {
				return 0, err
			}
		}
		seen := c.SeenAt
		if seen.IsZero() {
			seen = s.opts.Now()
		}
		seen = seen.UTC().Truncate(time.Second)
		at := seen.Format(timeFormat)
		k := foldKey{account: clean(c.Account, MaxShort), parents: parentsJSON(c.Parents), direction: c.Direction,
			host: clean(c.Host, MaxHost), hostSource: c.HostSource, ip: clean(c.IP, MaxShort),
			protocol: clean(c.Protocol, MaxShort), verdict: c.Verdict, decidedBy: c.DecidedBy,
			ruleOrigin: clean(c.RuleOrigin, MaxShort), mode: clean(c.Mode, MaxShort),
			program: pid, via: via, port: int(c.Port), rule: c.RuleNumber}
		var viaArg, ruleArg any
		if via != 0 {
			viaArg = via
		}
		if k.rule > 0 {
			ruleArg = k.rule
		}
		vals := []any{k.account, k.program, viaArg, k.parents, k.direction, k.host, k.hostSource, k.ip, k.port,
			k.protocol, k.verdict, k.decidedBy, k.ruleOrigin, ruleArg, k.mode}
		summary := c.Count > 1
		if r, ok := s.foldInto(k, seen); ok && !summary {
			// Every field is compared again: the row may have been pruned,
			// hidden, or its id taken by another row since.
			res, err := tx.ExecContext(ctx, `UPDATE connections SET repeat_count = repeat_count + 1,
				last_seen_at = max(last_seen_at, ?) WHERE id = ? AND seen_at = ? AND hidden = 0
				AND account = ? AND program_id = ? AND via_program_id IS ? AND parents = ? AND direction = ?
				AND host = ? AND host_source = ? AND ip = ? AND port = ? AND protocol = ?
				AND verdict = ? AND decided_by = ? AND rule_origin = ? AND rule_number IS ? AND mode = ?`,
				append([]any{at, r.id, r.at.Format(timeFormat)}, vals...)...)
			if err != nil {
				return 0, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return 0, err
			}
			if n == 1 {
				folded++
				if c.Socket != 0 {
					links = append(links, link{c.Socket, r.id})
				}
				continue
			}
		}
		last, count := at, uint64(1)
		if summary {
			count = c.Count
			if l := c.LastSeenAt.UTC().Truncate(time.Second); l.After(seen) {
				last = l.Format(timeFormat)
			}
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO connections (seen_at, last_seen_at, repeat_count, account,
			program_id, via_program_id, parents, direction, host, host_source, ip, port, protocol,
			verdict, decided_by, rule_origin, rule_number, mode)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			append([]any{at, last, count}, vals...)...).Scan(&id); err != nil {
			return 0, err
		}
		if !summary {
			s.remember(k, foldRow{id: id, at: seen})
			if c.Socket != 0 {
				links = append(links, link{c.Socket, id})
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for _, l := range links {
		s.sockets.put(l.socket, l.id)
	}
	return folded, nil
}

// programID returns the id of a program identity, made when it is new.
func programID(ctx context.Context, tx *sql.Tx, p Program, now string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO programs (path, ident, sha256, signer, signed, first_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (path, ident, sha256) DO UPDATE SET path = excluded.path
		RETURNING id`, clean(p.Path, MaxPath), clean(p.Ident, MaxShort), clean(p.SHA256, MaxShort),
		clean(p.Signer, MaxShort), p.Signature == rules.SignatureValid, now).Scan(&id)
	return id, err
}

// The reading of connection rows.

// MaxPageBytes bounds the text of the rows, or of the groups, one call
// returns: a page of the largest rows holds a few hundred of them, never the
// rows of MaxConnectionPage, so a caller cannot make zoyyad hold more.
const MaxPageBytes = 4 << 20

// MaxConnectionPage is the most rows one Connections call returns, and the
// most groups one ConnectionGroups call counts per page of its caller.
const MaxConnectionPage = 10000

// The directions a row may have; ConnectionQuery.Direction takes one, or ""
// for both.
const (
	DirectionOut = "out"
	DirectionIn  = "in"
)

// ConnectionQuery chooses connection rows. Every text is compared with the
// text as the log keeps it, escapes included (clean), so a value copied
// from the output finds its row.
type ConnectionQuery struct {
	Account   string    // "": every account
	Since     time.Time // zero: from the first row
	Until     time.Time // zero: to the last row; a row at Until is left out
	Direction string    // DirectionOut, DirectionIn or "" for both
	// Find is text that the program, the host or the address holds, in any
	// case of the ASCII letters. "": no search.
	Find string
	// Focus is one program, domain, host or address: a row matches when its
	// program is Focus or ends in "/"+Focus, its host is Focus or ends in
	// "."+Focus in any case of the ASCII letters, or its address is Focus.
	// "": no focus.
	Focus string
	// Denied keeps the rows of the connections that were held back: verdict
	// deny, or ask, which holds a flow back while nobody can be asked.
	Denied bool
	// Hide is a program whose rows are left out; "": none.
	Hide string
	// Follow takes the oldest rows above After, as a follower reads them.
	// Without it, the newest rows below Before, or from the newest row when
	// Before is 0.
	Follow        bool
	Before, After int64
	Limit         int // 1 to MaxConnectionPage; 0 means MaxConnectionPage
}

// ConnectionRow is one connection as the log keeps it.
type ConnectionRow struct {
	ID         int64    `json:"id"`
	SeenAt     string   `json:"seen_at"` // UTC, RFC 3339 to the second
	Account    string   `json:"account"`
	Program    string   `json:"program"`
	SHA256     string   `json:"sha256"` // "": not hashed (yet)
	Parents    []string `json:"parents"`
	Direction  string   `json:"direction"`
	Host       string   `json:"host"`
	HostSource string   `json:"host_source"`
	IP         string   `json:"ip"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"`
	Verdict    string   `json:"verdict"`
	DecidedBy  string   `json:"decided_by"`
	// RuleOrigin and RuleNumber name the rule that decided, by its place in
	// its file when the row was written; empty and 0 when no rule did.
	RuleOrigin string `json:"rule_origin,omitempty"`
	RuleNumber int    `json:"rule_number,omitempty"`
	Mode       string `json:"mode"`
	// AddressCheck: every connect of the row was a UDP connect whose socket
	// closed with nothing sent, as glibc does to sort the addresses of a
	// name. False when that is not proven.
	AddressCheck bool `json:"address_check,omitempty"`
}

// ConnectionPage is one answer of Connections.
type ConnectionPage struct {
	// Rows in the order the query reads them: the newest first, or with
	// Follow the oldest first.
	Rows []ConnectionRow
	// Last is the highest id in the log when it was read: the place to go on
	// from with After, so a follower sees only rows written after it.
	Last int64
	// More says rows past the last one returned match too.
	More bool
}

func (q ConnectionQuery) check() (ConnectionQuery, error) {
	switch {
	case q.Limit < 0 || q.Limit > MaxConnectionPage:
		return q, fmt.Errorf("limit %d is outside 0 to %d", q.Limit, MaxConnectionPage)
	case q.Before < 0 || q.After < 0:
		return q, errors.New("a row id is negative")
	case q.Follow && q.Before > 0:
		return q, errors.New("a follower reads above after, not below before")
	case !q.Follow && q.After > 0:
		return q, errors.New("after is a follower's place: set follow")
	case q.Direction != "" && q.Direction != DirectionOut && q.Direction != DirectionIn:
		return q, fmt.Errorf("unknown direction %q", clean(q.Direction, MaxShort))
	case len(q.Find) > MaxPath || len(q.Focus) > MaxPath || len(q.Hide) > MaxPath:
		return q, fmt.Errorf("a text to search is longer than %d bytes", MaxPath)
	}
	if q.Limit == 0 {
		q.Limit = MaxConnectionPage
	}
	return q, nil
}

// where is the condition of q over connections c joined with programs p,
// and its arguments.
func (q ConnectionQuery) where() (string, []any) {
	w := " WHERE 1 = 1"
	var args []any
	add := func(cond string, a ...any) {
		w += " AND " + cond
		args = append(args, a...)
	}
	if q.Account != "" {
		add("c.account = ?", q.Account)
	}
	if !q.Since.IsZero() {
		add("c.seen_at >= ?", q.Since.UTC().Format(timeFormat))
	}
	if !q.Until.IsZero() {
		add("c.seen_at < ?", q.Until.UTC().Format(timeFormat))
	}
	if q.Direction != "" {
		add("c.direction = ?", q.Direction)
	}
	if q.Find != "" {
		// instr, not LIKE: no character of the text is a pattern.
		add("(instr(lower(p.path), lower(?)) > 0 OR instr(lower(c.host), lower(?)) > 0 OR instr(lower(c.ip), lower(?)) > 0)",
			q.Find, q.Find, q.Find)
	}
	if q.Focus != "" {
		// A path is matched as it is, a host in any case of the ASCII
		// letters, as DNS compares names.
		add(`(p.path = ? OR substr(p.path, -length(?) - 1) = '/' || ?
			OR lower(c.host) = lower(?) OR substr(lower(c.host), -length(?) - 1) = '.' || lower(?) OR c.ip = ?)`,
			q.Focus, q.Focus, q.Focus, q.Focus, q.Focus, q.Focus, q.Focus)
	}
	if q.Denied {
		add("c.verdict IN ('deny', 'ask')")
	}
	if q.Hide != "" {
		add("p.path != ?", q.Hide)
	}
	return w, args
}

const connectionColumns = `c.id, c.seen_at, c.account, p.path, p.sha256, c.parents, c.direction, c.host,
	c.host_source, c.ip, c.port, c.protocol, c.verdict, c.decided_by, c.rule_origin, c.rule_number, c.mode,
	c.silent_count > 0 AND c.silent_count >= c.repeat_count`

func scanConnection(rows interface{ Scan(...any) error }) (ConnectionRow, error) {
	var r ConnectionRow
	var parents string
	var number sql.NullInt64
	if err := rows.Scan(&r.ID, &r.SeenAt, &r.Account, &r.Program, &r.SHA256, &parents, &r.Direction, &r.Host,
		&r.HostSource, &r.IP, &r.Port, &r.Protocol, &r.Verdict, &r.DecidedBy, &r.RuleOrigin, &number, &r.Mode,
		&r.AddressCheck); err != nil {
		return r, err
	}
	if number.Valid && number.Int64 > 0 && number.Int64 <= math.MaxInt32 {
		r.RuleNumber = int(number.Int64)
	}
	// The list was written by parentsJSON; a row someone edited by hand into
	// something else shows no parents rather than failing the whole read.
	if json.Unmarshal([]byte(parents), &r.Parents) != nil || r.Parents == nil {
		r.Parents = []string{}
	}
	return r, nil
}

// readTx runs f in one read transaction, so every query of f sees the log
// as it was at one moment, while the writer goes on.
func (s *Store) readTx(ctx context.Context, f func(*sql.Tx) error) error {
	if s.isClosed() {
		return ErrClosed
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // a read changes nothing to commit
	return f(tx)
}

// Connections returns the rows q chooses, at most q.Limit.
func (s *Store) Connections(ctx context.Context, q ConnectionQuery) (ConnectionPage, error) {
	q, err := q.check()
	if err != nil {
		return ConnectionPage{}, err
	}
	var page ConnectionPage
	err = s.readTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(id), 0) FROM connections").Scan(&page.Last); err != nil {
			return err
		}
		w, args := q.where()
		order := " ORDER BY c.id DESC"
		switch {
		case q.Follow:
			// Ids only grow while a row stays. When every row up to After
			// was pruned, the log was emptied and ids started again from 1:
			// each row there now came after the follower's last read.
			after := q.After
			if after > page.Last {
				after = 0
			}
			w += " AND c.id > ?"
			args = append(args, after)
			order = " ORDER BY c.id"
		case q.Before > 0:
			w += " AND c.id < ?"
			args = append(args, q.Before)
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+connectionColumns+
			" FROM connections c JOIN programs p ON p.id = c.program_id"+w+order+" LIMIT ?", append(args, q.Limit+1)...)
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
			r, err := scanConnection(rows)
			if err != nil {
				return err
			}
			page.Rows = append(page.Rows, r)
			size += r.textBytes()
		}
		return rows.Err()
	})
	if err != nil {
		return ConnectionPage{}, err
	}
	return page, nil
}

// textBytes is the size of the text of r, about what it takes in memory
// and in an answer before escaping.
func (r ConnectionRow) textBytes() int {
	n := 64 + len(r.SeenAt) + len(r.Account) + len(r.Program) + len(r.SHA256) + len(r.Direction) + len(r.Host) +
		len(r.HostSource) + len(r.IP) + len(r.Protocol) + len(r.Verdict) + len(r.DecidedBy) + len(r.Mode)
	for _, p := range r.Parents {
		n += len(p) + 16
	}
	return n
}

// The groupings of ConnectionGroups.
const (
	GroupProgram = "program"
	GroupDomain  = "domain" // the host's registered domain; the address of a row with no host
	GroupServer  = "server" // the host in lower case; the address of a row with no host
	// GroupProgramServer is one program and one server together.
	GroupProgramServer = "program-server"
)

// groupKeys are the SQL of each grouping's key.
var groupKeys = map[string]string{
	GroupProgram: "p.path",
	GroupDomain:  "CASE WHEN c.host = '' THEN c.ip ELSE zoyya_domain(c.host) END",
	GroupServer:  "CASE WHEN c.host = '' THEN c.ip ELSE lower(c.host) END",
	// The log escapes a line break in every text it keeps (clean), so one
	// between the two parts is never part of either.
	GroupProgramServer: "p.path || char(10) || CASE WHEN c.host = '' THEN c.ip ELSE lower(c.host) END",
}

// DomainOf is the registered domain of host: its public suffix and one
// label more, by the public suffix list built into zoyyad, in lower case.
// A host that is a suffix itself, or a single label, is its own domain. It
// looks nothing up.
func DomainOf(host string) string {
	if host == "" {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// zoyya_domain is DomainOf in SQL, so a grouping by domain is counted,
// ordered and cut into pages inside SQLite, and zoyyad holds one page of it.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("zoyya_domain", 1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			host, _ := args[0].(string)
			return DomainOf(host), nil
		})
}

// lastOfGroup is the SQL of one text per group that orders as its rows'
// last_seen_at, then id, and ends in the verdict and decided_by of that row:
// its max is the group's last row. Times are of one fixed width, the id is
// padded, and neither verdict nor decided_by holds a space (the table's
// checks), so the text compares as the row's place and splitLast cuts it.
const lastOfGroup = "max(c.last_seen_at || ' ' || printf('%020d', c.id) || ' ' || c.verdict || ' ' || c.decided_by)"

// splitLast sets g's last verdict and decided_by from a lastOfGroup text.
func (g *ConnectionGroup) splitLast(last string) {
	f := strings.Fields(last)
	if len(f) == 4 {
		g.LastVerdict, g.LastDecidedBy = f[2], f[3]
	}
}

// ConnectionGroup counts the rows of one program, domain or server.
type ConnectionGroup struct {
	Key         string
	Count       int64
	First, Last string // seen_at of the first and the last row
	// LastVerdict and LastDecidedBy are the verdict and decided_by of the
	// row seen last (by last_seen_at, then the higher id).
	LastVerdict, LastDecidedBy string
	// Program and Server are the two parts of Key, and LastID the id of the
	// row seen last, for GroupProgramServer only.
	Program, Server string
	LastID          int64
}

// splitPair sets the parts of a GroupProgramServer key, with a space
// between them in Key, and the id of the group's last row.
func (g *ConnectionGroup) splitPair(last string) {
	g.Program, g.Server, _ = strings.Cut(g.Key, "\n")
	g.Key = g.Program + " " + g.Server
	if f := strings.Fields(last); len(f) == 4 {
		g.LastID, _ = strconv.ParseInt(f[1], 10, 64) // the padded id lastOfGroup wrote
	}
}

// GroupPage is one page of ConnectionGroups.
type GroupPage struct {
	Groups []ConnectionGroup
	More   bool // groups past this page match too
}

// ConnectionGroups counts the connections q chooses per program, domain or server,
// the largest group first, then by key: the page after offset groups, at
// most q.Limit of them and MaxPageBytes of keys. A folded row counts as
// its repeats, and its last repeat is its group's last time. q.Follow, q.Before and
// q.After are not used.
func (s *Store) ConnectionGroups(ctx context.Context, q ConnectionQuery, by string, offset int) (GroupPage, error) {
	q.Follow, q.Before, q.After = false, 0, 0
	q, err := q.check()
	if err != nil {
		return GroupPage{}, err
	}
	key, ok := groupKeys[by]
	switch {
	case !ok:
		return GroupPage{}, fmt.Errorf("unknown grouping %q", clean(by, MaxShort))
	case offset < 0:
		return GroupPage{}, errors.New("the offset is negative")
	}
	var page GroupPage
	err = s.readTx(ctx, func(tx *sql.Tx) error {
		w, args := q.where()
		rows, err := tx.QueryContext(ctx, "SELECT "+key+", sum(c.repeat_count), min(c.seen_at), max(c.last_seen_at), "+lastOfGroup+
			" FROM connections c JOIN programs p ON p.id = c.program_id"+w+
			" GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT ? OFFSET ?", append(args, q.Limit+1, offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		size := 0
		for rows.Next() {
			if len(page.Groups) == q.Limit || size >= MaxPageBytes {
				page.More = true
				break
			}
			var g ConnectionGroup
			var last string
			if err := rows.Scan(&g.Key, &g.Count, &g.First, &g.Last, &last); err != nil {
				return err
			}
			g.splitLast(last)
			if by == GroupProgramServer {
				g.splitPair(last)
			}
			page.Groups = append(page.Groups, g)
			size += 96 + len(g.Key) + len(g.Program) + len(g.Server)
		}
		return rows.Err()
	})
	return page, err
}

// ConnectionCountries counts the connections q chooses per country, as
// ConnectionGroups does per program: the largest first, then by key, the
// page after offset groups, at most q.Limit of them. country names the
// country of an address (it is the country database, which the store does
// not hold); an address that does not parse goes to its "unknown" too.
// SQLite counts per address, and the addresses are summed per country here,
// so zoyyad holds one entry per address of the rows q chooses.
func (s *Store) ConnectionCountries(ctx context.Context, q ConnectionQuery, country func(netip.Addr) string, offset int) (GroupPage, error) {
	q.Follow, q.Before, q.After = false, 0, 0
	q, err := q.check()
	if err != nil {
		return GroupPage{}, err
	}
	if offset < 0 {
		return GroupPage{}, errors.New("the offset is negative")
	}
	byKey := map[string]*ConnectionGroup{}
	lastOf := map[string]string{} // the lastOfGroup text of each country
	err = s.readTx(ctx, func(tx *sql.Tx) error {
		w, args := q.where()
		rows, err := tx.QueryContext(ctx, "SELECT c.ip, sum(c.repeat_count), min(c.seen_at), max(c.last_seen_at), "+lastOfGroup+
			" FROM connections c JOIN programs p ON p.id = c.program_id"+w+" GROUP BY 1", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ip, last string
			var g ConnectionGroup
			if err := rows.Scan(&ip, &g.Count, &g.First, &g.Last, &last); err != nil {
				return err
			}
			a, _ := netip.ParseAddr(ip) // the zero Addr when it does not parse
			key := country(a)
			lastOf[key] = max(lastOf[key], last)
			if have := byKey[key]; have != nil {
				have.Count += g.Count
				have.First, have.Last = min(have.First, g.First), max(have.Last, g.Last)
				continue
			}
			g.Key = key
			byKey[key] = &g
		}
		return rows.Err()
	})
	if err != nil {
		return GroupPage{}, err
	}
	all := make([]ConnectionGroup, 0, len(byKey))
	for key, g := range byKey {
		g.splitLast(lastOf[key])
		all = append(all, *g)
	}
	slices.SortFunc(all, func(a, b ConnectionGroup) int {
		if a.Count != b.Count {
			return int(min(max(b.Count-a.Count, -1), 1))
		}
		return strings.Compare(a.Key, b.Key)
	})
	var page GroupPage
	if offset < len(all) {
		page.Groups = all[offset:]
	}
	if len(page.Groups) > q.Limit {
		page.Groups, page.More = page.Groups[:q.Limit], true
	}
	return page, nil
}

// Connection returns the row with id, when it is there and, with account
// set, that account's.
func (s *Store) Connection(ctx context.Context, id int64, account string) (ConnectionRow, bool, error) {
	var r ConnectionRow
	found := false
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		var err error
		r, err = scanConnection(tx.QueryRowContext(ctx, "SELECT "+connectionColumns+
			" FROM connections c JOIN programs p ON p.id = c.program_id WHERE c.id = ? AND (? = '' OR c.account = ?)",
			id, account, account))
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return err
		}
		found = true
		return nil
	})
	return r, found, err
}

// ProgramsNamed returns the programs with rows, of account when it is set,
// whose text is name or ends in "/"+name: at most max, in order.
func (s *Store) ProgramsNamed(ctx context.Context, name, account string, max int) ([]string, error) {
	if len(name) > MaxPath {
		return nil, fmt.Errorf("a program name is longer than %d bytes", MaxPath)
	}
	var paths []string
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT p.path FROM programs p
			WHERE (p.path = ? OR substr(p.path, -length(?) - 1) = '/' || ?)
			AND EXISTS (SELECT 1 FROM connections c WHERE c.program_id = p.id AND (? = '' OR c.account = ?))
			ORDER BY p.path LIMIT ?`, name, name, name, account, account, max)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			paths = append(paths, p)
		}
		return rows.Err()
	})
	return paths, err
}

// MaxServers is the most servers ProgramStats lists.
const MaxServers = 20

// ServerCount counts the rows of one program to one server, port and
// protocol. The host is in lower case: DNS names do not differ by case.
type ServerCount struct {
	Host     string `json:"host"`
	IP       string `json:"ip"` // for a row with no host; "" when Host is set
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Count    int64  `json:"count"`
	Last     string `json:"last_seen_at"`
}

// HashCount counts the rows of one program with one hash of its file.
type HashCount struct {
	SHA256 string `json:"sha256"` // "": rows written before the file was hashed
	Count  int64  `json:"count"`
}

// ProgramStats are the counts of one program's rows.
type ProgramStats struct {
	Count       int64
	First, Last string // seen_at
	Accounts    int64  // how many accounts the rows are of
	Servers     int64  // how many servers, ports and protocols
	// Top are the servers with the most rows, at most MaxServers.
	Top    []ServerCount
	Hashes []HashCount // the most rows first
	// Newest is the newest row of the program.
	Newest ConnectionRow
}

// ProgramStats counts the rows of the program with this text, of account
// when it is set. found is false when it has none.
func (s *Store) ProgramStats(ctx context.Context, path, account string) (st ProgramStats, found bool, err error) {
	const from = " FROM connections c JOIN programs p ON p.id = c.program_id WHERE p.path = ? AND (? = '' OR c.account = ?)"
	args := []any{path, account, account}
	err = s.readTx(ctx, func(tx *sql.Tx) error {
		var first, last sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT coalesce(sum(c.repeat_count), 0), min(c.seen_at), max(c.last_seen_at), count(DISTINCT c.account),"+
			" count(DISTINCT lower(c.host) || ' ' || CASE WHEN c.host = '' THEN c.ip ELSE '' END || ' ' || c.port || ' ' || c.protocol)"+
			from, args...).Scan(&st.Count, &first, &last, &st.Accounts, &st.Servers); err != nil {
			return err
		}
		if st.Count == 0 {
			return nil
		}
		found, st.First, st.Last = true, first.String, last.String
		var err error
		if st.Newest, err = scanConnection(tx.QueryRowContext(ctx, "SELECT "+connectionColumns+from+
			" ORDER BY c.id DESC LIMIT 1", args...)); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT lower(c.host), CASE WHEN c.host = '' THEN c.ip ELSE '' END, c.port, c.protocol,"+
			" sum(c.repeat_count), max(c.last_seen_at)"+from+" GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC, 6 DESC LIMIT ?", append(args, MaxServers)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sc ServerCount
			if err := rows.Scan(&sc.Host, &sc.IP, &sc.Port, &sc.Protocol, &sc.Count, &sc.Last); err != nil {
				return err
			}
			st.Top = append(st.Top, sc)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		hrows, err := tx.QueryContext(ctx, "SELECT p.sha256, sum(c.repeat_count)"+from+" GROUP BY 1 ORDER BY 2 DESC, 1", args...)
		if err != nil {
			return err
		}
		defer hrows.Close()
		for hrows.Next() {
			var h HashCount
			if err := hrows.Scan(&h.SHA256, &h.Count); err != nil {
				return err
			}
			st.Hashes = append(st.Hashes, h)
		}
		return hrows.Err()
	})
	return st, found, err
}
