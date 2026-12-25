package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/out"
)

// Who made a change, as the audit names it.
type Who string

// The kinds of author.
const (
	WhoPerson     Who = "person"
	WhoAgent      Who = "agent"
	WhoManagement Who = "management"
	WhoBreakGlass Who = "break-glass"
	WhoDaemon     Who = "daemon" // a start, a stop, a gap, a migration
	WhoFile       Who = "file"   // a hand edit of a file the daemon did not make
)

// Authors are the kinds of author, in a fixed order.
func Authors() []Who {
	return []Who{WhoPerson, WhoAgent, WhoManagement, WhoBreakGlass, WhoDaemon, WhoFile}
}

func (w Who) valid() bool {
	switch w {
	case WhoPerson, WhoAgent, WhoManagement, WhoBreakGlass, WhoDaemon, WhoFile:
		return true
	}
	return false
}

// The outcomes the store writes itself. Any other outcome is an error code.
const (
	OutcomePending = "pending" // recorded, not yet applied: Commit or Abort follows
	OutcomeOK      = "ok"
	OutcomeFailed  = "failed" // the change failed without an error code
	// OutcomeInterrupted: the change started and its outcome was never
	// recorded. A panic in its apply writes it at once; a crash, or an
	// outcome row that could not be written, gets it from the daemon at the
	// next start.
	OutcomeInterrupted = "interrupted"
)

var codeShape = regexp.MustCompile(`^[A-Z]+(_[A-Z]+)*$`)

func validOutcome(o string) bool {
	return o == OutcomeOK || o == OutcomeFailed || (len(o) <= MaxShort && codeShape.MatchString(o))
}

// Arg is one argument of a command: its flag or name, and its value.
type Arg struct {
	Name  string
	Value string
	// Secret: the value never reaches the database; the row keeps the
	// first 8 hex digits of its SHA-256.
	Secret bool
}

// Entry is one change, one refusal of a change, or one daemon event.
type Entry struct {
	Who       Who
	Account   string // uid or SID
	PID       int32
	Program   string // the caller's program path
	AgentName string
	Command   string // the command path, such as "rule create"
	Args      []Arg
	DryRun    bool
	// Outcome is empty for a change about to be applied: the row is
	// pending, and Commit or Abort records what happened. Otherwise the row
	// is final: "ok" or an error code (a refusal).
	Outcome     string
	StateBefore string // hash of the files before
	StateAfter  string // hash of the files after, for a final row
}

// Row is one audit row as stored. Every text field is escaped and bounded.
type Row struct {
	Seq         int64           `json:"seq"`
	At          string          `json:"at"`
	Ref         int64           `json:"ref,omitempty"` // the row this one gives the outcome of
	Who         Who             `json:"who"`
	Account     string          `json:"account"`
	PID         int32           `json:"pid"`
	Program     string          `json:"program"`
	AgentName   string          `json:"agent_name,omitempty"`
	Command     string          `json:"command"`
	Args        json.RawMessage `json:"args"`
	DryRun      bool            `json:"dry_run"`
	Outcome     string          `json:"outcome"`
	StateBefore string          `json:"state_before,omitempty"`
	StateAfter  string          `json:"state_after,omitempty"`
	Prev        string          `json:"prev"`
	Hash        string          `json:"hash"`
}

// Head is the end of the chain: the number of the last row and its hash.
type Head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// Anchor keeps the head somewhere the database is not: the system log now,
// a checkpoint signed with the device key later. Anchor is called after
// each audit row commits, in the order of the rows, and must not block.
type Anchor interface {
	Anchor(h Head)
}

// zeroHash is the prev of the first row.
var zeroHash = strings.Repeat("0", 64)

// ErrLogFailed wraps every failure to write an audit row: the change it
// was for must be refused.
var ErrLogFailed = errors.New("the audit row was not written")

// ErrOutcomeNotRecorded says that a change was applied and the row with its
// outcome was not written: not a refusal, because the change happened. Its
// row stays "pending" until the next start marks it "interrupted"; the
// daemon says so in its own log.
var ErrOutcomeNotRecorded = errors.New("the change was applied and its outcome row was not written")

// ErrTooLarge is the refusal of a row over its limit.
var ErrTooLarge = errors.New("too large")

// ErrNotPending is the refusal to mark a row that is not a pending change,
// or one that has its mark already.
var ErrNotPending = errors.New("not a pending change")

// row validates e and makes the stored form of it, without the chain.
func (e Entry) row() (Row, error) {
	if !e.Who.valid() {
		return Row{}, fmt.Errorf("unknown author %q", clean(string(e.Who), MaxShort))
	}
	if e.Command == "" {
		return Row{}, errors.New("no command")
	}
	outcome := e.Outcome
	if outcome == "" {
		outcome = OutcomePending
	} else if !validOutcome(outcome) {
		return Row{}, fmt.Errorf("outcome %q is not ok, failed or an error code", clean(outcome, MaxShort))
	}
	args, err := canonicalArgs(e.Args)
	if err != nil {
		return Row{}, err
	}
	return Row{
		Who: e.Who, Account: clean(e.Account, MaxShort), PID: e.PID, Program: clean(e.Program, MaxPath),
		AgentName: clean(e.AgentName, MaxShort), Command: clean(e.Command, MaxShort), Args: args,
		DryRun: e.DryRun, Outcome: outcome, StateBefore: clean(e.StateBefore, MaxShort),
		StateAfter: clean(e.StateAfter, MaxShort),
	}, nil
}

// canonicalArgs is the arguments as one JSON object with sorted keys:
// names and values escaped and bounded, secrets redacted.
func canonicalArgs(args []Arg) (json.RawMessage, error) {
	m := make(map[string]string, len(args))
	for _, a := range args {
		name := clean(a.Name, MaxShort)
		if name == "" {
			return nil, errors.New("an argument has no name")
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("argument %q is given twice", name)
		}
		if isSecret(a) {
			m[name] = redact(a.Value)
		} else {
			m[name] = clean(a.Value, MaxNote)
		}
	}
	b, err := json.Marshal(m) // map keys are sorted
	if err != nil {
		return nil, err
	}
	if len(b) > MaxArgs {
		return nil, fmt.Errorf("arguments: %w: %d bytes, the limit is %d", ErrTooLarge, len(b), MaxArgs)
	}
	return b, nil
}

// canonical is the content a row's hash covers: every field but the hash,
// in a fixed order.
func (r Row) canonical() []byte {
	dry := 0
	if r.DryRun {
		dry = 1
	}
	b, _ := json.Marshal([]any{ // strings and numbers only: never fails
		r.Seq, r.At, r.Ref, string(r.Who), r.Account, r.PID, r.Program, r.AgentName, r.Command,
		string(r.Args), dry, r.Outcome, r.StateBefore, r.StateAfter, r.Prev,
	})
	return b
}

// validUTF8 reports whether every text field is valid UTF-8, as the store
// writes it.
func (r Row) validUTF8() bool {
	for _, s := range []string{r.At, string(r.Who), r.Account, r.Program, r.AgentName, r.Command,
		string(r.Args), r.Outcome, r.StateBefore, r.StateAfter, r.Prev, r.Hash} {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

// chainHash is SHA-256 of the previous hash and the canonical content.
func chainHash(prev string, canonical []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil))
}

// Audit records e and returns its row number. With no Outcome the row is a
// pending change: apply the change only after Audit returns no error, then
// call Commit or Abort. An error means nothing was recorded and the change
// must be refused; it matches ErrLogFailed when the log could not be
// written.
func (s *Store) Audit(ctx context.Context, e Entry) (int64, error) {
	if e.Command == CommandPrune {
		// Only the prune writes it: Check takes it as the reason the chain
		// starts where it does.
		return 0, fmt.Errorf("%q is the row of the audit's own prune", CommandPrune)
	}
	r, err := e.row()
	if err != nil {
		return 0, err
	}
	h, err := s.appendRow(ctx, func(*sql.Tx) (Row, error) { return r, nil })
	return h.Seq, err
}

// Commit records that the pending change seq was applied; stateAfter is the
// hash of the files after it.
func (s *Store) Commit(ctx context.Context, seq int64, stateAfter string) error {
	return s.mark(ctx, seq, "", OutcomeOK, stateAfter)
}

// Abort records that the pending change seq was not applied, with the error
// code that stopped it (or "failed").
func (s *Store) Abort(ctx context.Context, seq int64, code string) error {
	if code == OutcomeOK || !validOutcome(code) {
		return fmt.Errorf("outcome %q is not failed or an error code", clean(code, MaxShort))
	}
	return s.mark(ctx, seq, "", code, "")
}

// mark writes the outcome row of the pending change seq, with the account
// and program of the change, so its account sees it in its list. by names
// the author when it is not the change's own: the daemon.
func (s *Store) mark(ctx context.Context, seq int64, by Who, outcome, stateAfter string) error {
	_, err := s.appendRow(ctx, func(tx *sql.Tx) (Row, error) {
		var r Row
		var pid, dry int64 // read wide, so an edited value is named, not a scan error
		err := tx.QueryRowContext(ctx, `SELECT who, account, pid, program, agent_name, command, dry_run,
			outcome, state_before FROM audit WHERE seq = ?`, seq).Scan(&r.Who, &r.Account, &pid,
			&r.Program, &r.AgentName, &r.Command, &dry, &r.Outcome, &r.StateBefore)
		if errors.Is(err, sql.ErrNoRows) {
			return Row{}, fmt.Errorf("row %d: %w", seq, ErrNotPending)
		}
		if err != nil {
			return Row{}, err
		}
		if pid != int64(int32(pid)) || (dry != 0 && dry != 1) {
			return Row{}, wrongKind(seq)
		}
		r.PID = int32(pid)
		if r.Outcome != OutcomePending {
			return Row{}, fmt.Errorf("row %d: %w", seq, ErrNotPending)
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit WHERE ref = ?", seq).Scan(&n); err != nil {
			return Row{}, err
		}
		if n > 0 {
			return Row{}, fmt.Errorf("row %d has its outcome already: %w", seq, ErrNotPending)
		}
		r.Ref, r.DryRun, r.Outcome = seq, dry != 0, outcome
		r.Args, r.StateAfter = json.RawMessage("{}"), clean(stateAfter, MaxShort)
		if by != "" {
			r.Who = by
		}
		return r, nil
	})
	return err
}

// markInterrupted gives every pending change without an outcome row the
// outcome "interrupted", written by the daemon. Open runs it after the
// chain's head checks, before anything else can write.
func (s *Store) markInterrupted(ctx context.Context) error {
	rows, err := s.w.QueryContext(ctx, `SELECT seq FROM audit AS a WHERE outcome = ?
		AND NOT EXISTS (SELECT 1 FROM audit AS b WHERE b.ref = a.seq) ORDER BY seq`, OutcomePending)
	if err != nil {
		return err
	}
	var seqs []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			_ = rows.Close()
			return err
		}
		seqs = append(seqs, seq)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, seq := range seqs {
		if err := s.mark(ctx, seq, WhoDaemon, OutcomeInterrupted, ""); err != nil {
			return fmt.Errorf("marking the change of row %d as interrupted: %w", seq, err)
		}
	}
	return nil
}

// Change records e, runs apply, and records its outcome. apply never runs
// when the record cannot be written. apply returns the hash of the files
// after the change. When apply succeeded and its outcome row could not be
// written, the error matches ErrOutcomeNotRecorded and not ErrLogFailed.
func (s *Store) Change(ctx context.Context, e Entry, apply func(context.Context) (string, error)) error {
	if e.Outcome != "" {
		return errors.New("a change has no outcome before it runs")
	}
	seq, err := s.Audit(ctx, e)
	if err != nil {
		return err
	}
	// The outcome row is written even when the caller gave up meanwhile:
	// what apply did, happened.
	mctx := context.WithoutCancel(ctx)
	defer func() {
		if p := recover(); p != nil {
			// What apply did before it broke is not known: the row says so,
			// and the panic goes on.
			_ = s.mark(mctx, seq, "", OutcomeInterrupted, "")
			panic(p)
		}
	}()
	after, aerr := apply(ctx)
	if aerr != nil {
		code := OutcomeFailed
		var oe *out.Error
		if errors.As(aerr, &oe) && validOutcome(oe.Code) {
			code = oe.Code
		}
		if merr := s.Abort(mctx, seq, code); merr != nil {
			return errors.Join(aerr, merr) // not applied: a refusal either way
		}
		return aerr
	}
	if err := s.Commit(mctx, seq, after); err != nil {
		// %v, not %w: this is not ErrLogFailed, the change was not refused.
		return fmt.Errorf("%w: %v", ErrOutcomeNotRecorded, err)
	}
	return nil
}

// appendRow adds the row build makes, inside one write transaction, at the
// end of the chain, and moves the head in the same transaction.
func (s *Store) appendRow(ctx context.Context, build func(*sql.Tx) (Row, error)) (Head, error) {
	s.amu.Lock()
	defer s.amu.Unlock()
	if s.closed.Load() {
		return Head{}, ErrClosed
	}
	h, err := s.appendLocked(ctx, build)
	if err != nil {
		// The head in memory follows the database, whatever failed.
		if lerr := s.loadHeadLocked(ctx); lerr != nil {
			err = errors.Join(err, lerr)
		}
		return Head{}, err
	}
	s.moveHeadLocked(h)
	return h, nil
}

// moveHeadLocked takes h as the head after its row committed, and gives it
// to the anchor. The caller holds amu.
func (s *Store) moveHeadLocked(h Head) {
	s.head = h
	if s.opts.Anchor != nil {
		s.opts.Anchor.Anchor(h)
	}
}

func (s *Store) appendLocked(ctx context.Context, build func(*sql.Tx) (Row, error)) (Head, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	r, err := build(tx)
	if err != nil {
		var ce *ChainError
		if errors.Is(err, ErrNotPending) || errors.As(err, &ce) {
			return Head{}, err
		}
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	h, err := s.insertRow(ctx, tx, r)
	if err != nil {
		return Head{}, err
	}
	if err := s.fault("commit"); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	if err := tx.Commit(); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	return h, nil
}

// insertRow puts r at the end of the chain inside tx and moves the head in
// meta in the same transaction. The caller holds amu and commits tx.
func (s *Store) insertRow(ctx context.Context, tx *sql.Tx, r Row) (Head, error) {
	r.Seq, r.Prev, r.At = s.head.Seq+1, s.head.Hash, s.now()
	c := r.canonical()
	if len(c) > MaxRow {
		return Head{}, fmt.Errorf("audit row: %w: %d bytes, the limit is %d", ErrTooLarge, len(c), MaxRow)
	}
	r.Hash = chainHash(r.Prev, c)
	var ref any
	if r.Ref != 0 {
		ref = r.Ref
	}
	if err := s.fault("insert"); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit (seq, at, ref, who, account, pid, program,
		agent_name, command, args, dry_run, outcome, state_before, state_after, prev, hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Seq, r.At, ref, string(r.Who), r.Account, r.PID, r.Program, r.AgentName, r.Command,
		string(r.Args), r.DryRun, r.Outcome, r.StateBefore, r.StateAfter, r.Prev, r.Hash); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	h := Head{Seq: r.Seq, Hash: r.Hash}
	if err := s.fault("head"); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	if err := setMeta(ctx, tx, metaHead, h); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrLogFailed, err)
	}
	return h, nil
}

func (s *Store) fault(step string) error {
	if s.opts.fault == nil {
		return nil
	}
	return s.opts.fault(step)
}

// The keys of the meta table that hold a head.
const (
	metaHead     = "audit_head" // the last row
	metaPrunedTo = "pruned_to"  // the last row pruned
)

func (h Head) text() string { return strconv.FormatInt(h.Seq, 10) + " " + h.Hash }

func parseHead(v string) (Head, error) {
	n, hash, ok := strings.Cut(v, " ")
	seq, err := strconv.ParseInt(n, 10, 64)
	if !ok || err != nil || seq < 0 || len(hash) != 64 {
		return Head{}, fmt.Errorf("a head %q in meta is not <seq> <hash>", clean(v, MaxShort))
	}
	return Head{Seq: seq, Hash: hash}, nil
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// getMeta reads a head from meta; missing gives the start of the chain.
func getMeta(ctx context.Context, q querier, key string) (Head, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return Head{Hash: zeroHash}, nil
	}
	if err != nil {
		return Head{}, err
	}
	return parseHead(v)
}

func setMeta(ctx context.Context, tx *sql.Tx, key string, h Head) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, h.text())
	return err
}

// loadHead reads the head at open and refuses a database whose last row is
// not the head in meta: writing on would hide a cut tail.
func (s *Store) loadHead(ctx context.Context) error {
	s.amu.Lock()
	defer s.amu.Unlock()
	return s.loadHeadLocked(ctx)
}

func (s *Store) loadHeadLocked(ctx context.Context) error {
	h, err := getMeta(ctx, s.w, metaHead)
	if err != nil {
		return err
	}
	pruned, err := getMeta(ctx, s.w, metaPrunedTo)
	if err != nil {
		return err
	}
	last := pruned
	err = s.w.QueryRowContext(ctx, "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&last.Seq, &last.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if last != h {
		// The first row that does not fit: past the shorter of the two ends,
		// or the last row itself when only its hash differs.
		first := min(h.Seq, last.Seq) + 1
		if h.Seq == last.Seq {
			first = h.Seq
		}
		return &ChainError{Seq: first, Why: fmt.Sprintf("the head in meta is row %d, the last row is %d", h.Seq, last.Seq)}
	}
	s.head = h
	return nil
}

// ErrChainBroken matches every ChainError.
var ErrChainBroken = errors.New("the audit chain does not check")

// ChainError names the first row of the audit that does not check.
type ChainError struct {
	Seq int64
	Why string
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("the audit chain does not check at row %d: %s", e.Seq, e.Why)
}

// Is makes a ChainError match ErrChainBroken.
func (e *ChainError) Is(target error) bool { return target == ErrChainBroken }

// wrongKind is the ChainError of a row with a value its Go field cannot
// hold, such as a pid over 32 bits: the row was edited.
func wrongKind(seq int64) *ChainError {
	return &ChainError{Seq: seq, Why: "a field holds a value of the wrong kind"}
}

// checkPageRows is how many rows Check reads in one read transaction.
const checkPageRows = 5000

// CheckResult is a chain that checks: from the last pruned row to the head.
type CheckResult struct {
	Rows int64 `json:"rows"`
	From Head  `json:"from"`
	Head Head  `json:"head"`
}

// Check walks the audit chain from the last pruned row to the head in meta.
// A row that was changed, removed or moved, a row put in the middle or added
// at the end without the head, a tail cut off, and rows removed from the
// start that the newest prune row does not name give a *ChainError that
// names the first row that does not check. The chain has no key: rows
// written with correct hashes and the head moved check (see the package
// documentation).
//
// It reads checkPageRows rows per read transaction, so a long chain holds
// no read open for its whole walk. Rows written meanwhile are walked too;
// a prune meanwhile starts the walk again from the new start, a few times
// at most.
func (s *Store) Check(ctx context.Context) (CheckResult, error) {
	for range 4 {
		res, err := s.checkOnce(ctx)
		if !errors.Is(err, errStartMoved) {
			return res, err
		}
	}
	return CheckResult{}, errors.New("the audit was pruned again and again while it was checked")
}

// errStartMoved: a prune moved the start of the chain during a walk.
var errStartMoved = errors.New("the start of the chain moved")

// checkWalk is the state of one walk of the chain.
type checkWalk struct {
	from   Head
	last   Head
	n      int64
	pruned *Row // the newest prune row
}

func (s *Store) checkOnce(ctx context.Context) (CheckResult, error) {
	w := checkWalk{}
	for first := true; ; first = false {
		if s.isClosed() {
			return CheckResult{}, ErrClosed
		}
		head, done, err := s.checkPage(ctx, &w, first)
		if err != nil || done {
			if err != nil {
				return CheckResult{}, err
			}
			if err := checkStart(w.from, w.pruned); err != nil {
				return CheckResult{}, err
			}
			return CheckResult{Rows: w.n, From: w.from, Head: head}, nil
		}
		if s.opts.betweenPages != nil {
			s.opts.betweenPages()
		}
	}
}

// checkPage walks the next page of rows in one read transaction. done says
// the walk reached the head read in that same transaction with no row
// after it.
func (s *Store) checkPage(ctx context.Context, w *checkWalk, first bool) (Head, bool, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Head{}, false, err
	}
	defer func() { _ = tx.Rollback() }() // read only: nothing to keep
	from, err := getMeta(ctx, tx, metaPrunedTo)
	if err != nil {
		return Head{}, false, err
	}
	switch {
	case first:
		w.from, w.last = from, from
	case from != w.from:
		return Head{}, false, errStartMoved
	}
	head, err := getMeta(ctx, tx, metaHead)
	if err != nil {
		return Head{}, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, at, coalesce(ref, 0), who, account, pid, program,
		agent_name, command, args, dry_run, outcome, state_before, state_after, prev, hash
		FROM audit WHERE seq > ? ORDER BY seq LIMIT ?`, w.last.Seq, s.opts.checkPage)
	if err != nil {
		return Head{}, false, err
	}
	defer rows.Close()
	read := 0
	for rows.Next() {
		read++
		var r Row
		var args string
		if err := rows.Scan(&r.Seq, &r.At, &r.Ref, &r.Who, &r.Account, &r.PID, &r.Program, &r.AgentName,
			&r.Command, &args, &r.DryRun, &r.Outcome, &r.StateBefore, &r.StateAfter, &r.Prev, &r.Hash); err != nil {
			// A scan error is a value its field cannot hold, such as a pid
			// over 32 bits: the row was edited. Scan fills the columns in
			// order, so the seq, the first one, is read when it is not 0.
			seq := r.Seq
			if seq == 0 {
				seq = w.last.Seq + 1
			}
			return Head{}, false, wrongKind(seq)
		}
		r.Args = json.RawMessage(args)
		last := w.last
		switch {
		case r.Seq != last.Seq+1:
			return Head{}, false, &ChainError{Seq: last.Seq + 1, Why: fmt.Sprintf("the next row is %d", r.Seq)}
		case r.Prev != last.Hash:
			return Head{}, false, &ChainError{Seq: r.Seq, Why: "it does not follow the row before it"}
		case !r.validUTF8():
			// JSON would hash a raw byte as the replacement character.
			return Head{}, false, &ChainError{Seq: r.Seq, Why: "a field is not valid UTF-8"}
		case chainHash(r.Prev, r.canonical()) != r.Hash:
			return Head{}, false, &ChainError{Seq: r.Seq, Why: "its content does not match its hash"}
		case r.Seq > head.Seq:
			// A row past the head of this same read: added without the head.
			return Head{}, false, &ChainError{Seq: r.Seq,
				Why: fmt.Sprintf("the head is row %d, the rows go on to %d", head.Seq, r.Seq)}
		}
		if r.Who == WhoDaemon && r.Command == CommandPrune {
			w.pruned = &r
		}
		w.last = Head{Seq: r.Seq, Hash: r.Hash}
		w.n++
	}
	if err := rows.Err(); err != nil {
		return Head{}, false, err
	}
	if read == s.opts.checkPage {
		return head, false, nil
	}
	if w.last != head {
		return Head{}, false, &ChainError{Seq: w.last.Seq + 1,
			Why: fmt.Sprintf("the head is row %d, the rows end at %d", head.Seq, w.last.Seq)}
	}
	return head, true, nil
}

// checkStart checks that the newest prune row names the row the chain starts
// after, so rows removed from the start are explained inside the chain.
func checkStart(from Head, pruned *Row) error {
	if pruned == nil {
		if from.Seq == 0 {
			return nil
		}
		return &ChainError{Seq: from.Seq + 1,
			Why: fmt.Sprintf("the rows up to %d were removed and no prune row names them", from.Seq)}
	}
	var a struct {
		To   string `json:"to"`
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(pruned.Args, &a); err != nil || a.To != strconv.FormatInt(from.Seq, 10) || a.Hash != from.Hash {
		return &ChainError{Seq: pruned.Seq,
			Why: fmt.Sprintf("this prune row does not name row %d, the one the chain starts after", from.Seq)}
	}
	return nil
}

func (s *Store) isClosed() bool { return s.closed.Load() }

// ListOptions choose audit rows.
type ListOptions struct {
	Who     Who       // "": every author
	Account string    // "": every account
	Since   time.Time // zero: from the start
	Until   time.Time // zero: to the end
	// Before keeps the rows below this row number, for the next page of a
	// reader that goes from the newest down; 0: from the newest.
	Before int64
	Limit  int // 0: 100; at most 10 000
}

// MaxList is the most rows one List returns.
const MaxList = 10000

// AuditPage is one page of audit rows, the newest first.
type AuditPage struct {
	Rows []Row
	// More says older rows match too: below the last row of Rows, or past
	// MaxPageBytes of text.
	More bool
}

// List returns one page of audit rows, the newest first: at most o.Limit
// of them and MaxPageBytes of text, read in one statement, so a page is
// whole while rows are written.
func (s *Store) List(ctx context.Context, o ListOptions) (AuditPage, error) {
	if s.isClosed() {
		return AuditPage{}, ErrClosed
	}
	switch {
	case o.Limit < 0 || o.Limit > MaxList:
		return AuditPage{}, fmt.Errorf("limit %d is outside 0 to %d", o.Limit, MaxList)
	case o.Before < 0:
		return AuditPage{}, fmt.Errorf("row %d is not a row number", o.Before)
	case o.Limit == 0:
		o.Limit = 100
	}
	if o.Who != "" && !o.Who.valid() {
		return AuditPage{}, fmt.Errorf("unknown author %q", clean(string(o.Who), MaxShort))
	}
	q := `SELECT seq, at, coalesce(ref, 0), who, account, pid, program, agent_name, command, args,
		dry_run, outcome, state_before, state_after, prev, hash FROM audit WHERE 1 = 1`
	var args []any
	if o.Who != "" {
		q += " AND who = ?"
		args = append(args, string(o.Who))
	}
	if o.Account != "" {
		q += " AND account = ?"
		args = append(args, o.Account)
	}
	if !o.Since.IsZero() {
		q += " AND at >= ?"
		args = append(args, o.Since.UTC().Format(timeFormat))
	}
	if !o.Until.IsZero() {
		q += " AND at < ?"
		args = append(args, o.Until.UTC().Format(timeFormat))
	}
	if o.Before > 0 {
		q += " AND seq < ?"
		args = append(args, o.Before)
	}
	q += " ORDER BY seq DESC LIMIT ?"
	args = append(args, o.Limit+1)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return AuditPage{}, err
	}
	defer rows.Close()
	var page AuditPage
	size := 0
	for rows.Next() {
		if len(page.Rows) == o.Limit || size >= MaxPageBytes {
			page.More = true
			break
		}
		var r Row
		var a string
		if err := rows.Scan(&r.Seq, &r.At, &r.Ref, &r.Who, &r.Account, &r.PID, &r.Program, &r.AgentName,
			&r.Command, &a, &r.DryRun, &r.Outcome, &r.StateBefore, &r.StateAfter, &r.Prev, &r.Hash); err != nil {
			// As in Check: the row was edited. The seq, the first column,
			// is read.
			return AuditPage{}, wrongKind(r.Seq)
		}
		if !json.Valid([]byte(a)) {
			// The store writes a JSON object: other text was put there by
			// hand, and as a raw value it would break the answer.
			return AuditPage{}, wrongKind(r.Seq)
		}
		r.Args = json.RawMessage(a)
		page.Rows = append(page.Rows, r)
		size += r.textBytes()
	}
	return page, rows.Err()
}

// textBytes is about the size of r as JSON, for the bound of a page.
func (r Row) textBytes() int {
	return 256 + len(r.At) + len(r.Who) + len(r.Account) + len(r.Program) + len(r.AgentName) + len(r.Command) +
		len(r.Args) + len(r.Outcome) + len(r.StateBefore) + len(r.StateAfter) + len(r.Prev) + len(r.Hash)
}
