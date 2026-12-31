package config

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// The files of the config folder, and the folder of last good copies in the
// state folder.
const (
	RulesFile    = "rules.toml"
	SettingsFile = "config.toml"
	LastGoodDir  = "last-good"
	// ManagedName names the managed policy among the file states.
	ManagedName = "managed"
)

// Where the content in force of a file came from.
const (
	FromFile     = "file"      // the file, or the parts of it that tighten
	FromKept     = "kept"      // the file failed: the content in force stays
	FromLastGood = "last-good" // the file failed at start: the last good copy
	FromDefault  = "default"   // no file, or it failed with no copy: the install defaults
	FromStrict   = "strictest" // the file failed and the last good copy could not be used: the strictest content
)

// BaseAbsent is the base of a change planned while its file was not there:
// the write is refused when a file is there now.
const BaseAbsent = "absent"

// ErrManagedLocked is the refusal of a local write to what the managed tier
// sets: its rules, and the settings it locks.
var ErrManagedLocked = errors.New("set by the managed policy")

// errCopyMissing is why a missing last good copy is not used when zoyyad ran
// before: it may have been deleted to make a hand edit apply whole.
var errCopyMissing = errors.New("the copy is missing, and zoyyad ran here before")

// Paths are the folders of the store.
type Paths struct {
	Dir   string // the config folder: rules.toml and config.toml
	State string // the state folder: last-good/ lives in it
}

// Options make a Store.
type Options struct {
	Paths Paths
	// Owner is the account that may own the files and folders besides root.
	// zoyyad runs as root and leaves it 0.
	Owner uint32
	// Managed gives the managed tier. nil: there is none.
	Managed ManagedSource
	// RanBefore says the state folder shows zoyyad ran there before (its
	// log is there). A missing last good copy then cannot be told from a
	// deleted one, so it is judged as a copy that cannot be used. Someone
	// who deletes the log and the copies together (root) still makes the
	// start look like the first.
	RanBefore bool
	// Record writes the audit row of each change no command makes, before
	// the change takes effect. It is required.
	Record Recorder

	now            func() time.Time // the clock; nil: time.Now
	managedTimeout time.Duration    // how long Managed may take; 0: ManagedTimeout
}

// RollbackAfter is how long a hand edit to block-all waits for a
// confirmation before the mode in force before it comes back.
const RollbackAfter = 60 * time.Second

// ManagedTimeout bounds one call of ManagedSource.Managed.
const ManagedTimeout = 10 * time.Second

// rollback is a block-all from a hand edit that waits for its confirmation.
type rollback struct {
	to       rules.Mode
	deadline time.Time
}

// Rollback says whether block-all waits for its confirmation: the mode that
// comes back, and when. While it waits, the fail action is the one of the
// mode that comes back.
func (s *Snapshot) Rollback() (to rules.Mode, deadline time.Time, pending bool) {
	if s.rollback == nil {
		return "", time.Time{}, false
	}
	to = s.rollback.to
	if to == "" {
		to = rules.ModeSilentAllow
	}
	return to, s.rollback.deadline, true
}

// FailMode is the mode whose fail action holds while zoyyad is gone: the
// mode in force, or, while block-all waits for its confirmation, the mode
// that comes back.
func (s *Snapshot) FailMode() rules.Mode {
	if to, _, pending := s.Rollback(); pending {
		return to
	}
	return s.Mode()
}

// ConfirmMode confirms a block-all that waits for it: it stays, and becomes
// the last good copy. The caller checks the person tier first, and calls it
// inside store.Change, so the audit row is written before the change.
func (s *Store) ConfirmMode(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rollback == nil {
		return errors.New("no mode change waits for a confirmation")
	}
	s.rollback = nil
	s.rules.state.Problems = append(s.rules.state.Problems, keepLastGood(s, &s.rules, rulesFormat)...)
	s.publish()
	return nil
}

// expireRollback brings the earlier mode back when block-all was not
// confirmed in time. The caller holds s.mu.
func (s *Store) expireRollback() bool {
	if s.rollback == nil || s.now().Before(s.rollback.deadline) {
		return false
	}
	to := s.rollback.to
	s.rollback = nil
	s.rules.applied.Mode = to
	st := s.rules.state.clone()
	st.Problems = append(st.Problems, string(out.RollbackTimeout)+": block-all was not confirmed within 60 seconds; the mode before it is back")
	st.Problems = append(st.Problems, keepLastGood(s, &s.rules, rulesFormat)...)
	s.rules.state = st
	return true
}

// writeBack writes the content in force into rules.toml after a rollback,
// once its audit row is written (by a command or by hand, block-all came
// from the file; a crash in the wait cannot tell which), so the
// file names the mode in force and no part of it waits for an import. The
// state keeps its problems. The caller holds s.mu.
func (s *Store) writeBack() {
	problems := s.rules.state.Problems
	data, err := rules.Marshal(s.rules.applied)
	if err == nil {
		_, err = commit(s, &s.rules, rulesFormat, data, "")
	}
	if err != nil {
		problems = append(problems, "rules.toml still names block-all: "+err.Error())
	}
	s.rules.state.Problems = append(problems, s.rules.state.Problems...)
	s.rules.state.Problems = slices.Compact(s.rules.state.Problems)
}

// writeIDs writes the rules in force back into rules.toml when they differ
// from the file only by the ids a hand edit was given (a file from before
// rules had ids, or a rule added or kept without one), so the ids in the
// file are the ones commands and undo lines name. The audit row of the edit
// already names the content with its ids. A file with parts held is left as
// it is: writing it back would erase them. The caller holds s.mu.
func (s *Store) writeIDs() {
	st := s.rules.state
	if st.From != FromFile || len(st.Held) != 0 {
		return
	}
	data, err := rules.Marshal(s.rules.applied)
	if err != nil || hashOf(data) == st.Hash {
		return
	}
	if _, err := commit(s, &s.rules, rulesFormat, data, st.Hash); err != nil {
		st.Problems = append(st.Problems, "rule ids not written into rules.toml: "+err.Error())
		s.rules.state = st
		return
	}
	for _, p := range st.Problems {
		if !slices.Contains(s.rules.state.Problems, p) {
			s.rules.state.Problems = append(s.rules.state.Problems, p)
		}
	}
}

// startRollback makes a hand edit that switched the mode to block-all wait
// for its confirmation. The caller holds s.mu.
func (s *Store) startRollback(base rules.Set) {
	if s.rules.state.From != FromFile || s.rules.applied.Mode != rules.ModeBlockAll || base.Mode == rules.ModeBlockAll {
		return
	}
	s.rollback = &rollback{to: base.Mode, deadline: s.now().Add(RollbackAfter)}
	// The copy kept is the mode to go back to, so a crash in the window
	// starts the wait again instead of confirming block-all.
	s.rules.state.Problems = append(s.rules.state.Problems, keepLastGood(s, &s.rules, rulesFormat)...)
}

// settleRollback takes a hand edit made while block-all waits for its
// confirmation. The edit was judged against the mode that comes back, so
// what it put in force is never looser than that. When that is not
// block-all, the file no longer asks for block-all: the wait ends and the
// content in force becomes the last good copy. Otherwise the wait goes on
// with its deadline. The caller holds s.mu.
func (s *Store) settleRollback() {
	if s.rules.applied.Mode == rules.ModeBlockAll {
		return
	}
	s.rollback = nil
	s.rules.state.Problems = append(s.rules.state.Problems, keepLastGood(s, &s.rules, rulesFormat)...)
}

// Managed is the managed tier: rules that sit above the local ones and the
// settings it locks.
type Managed struct {
	Rules    rules.Set // every rule of origin managed
	Settings map[string]Value
}

// ManagedSource gives the verified managed policy. Nothing implements it
// until the managed tier is built; it is where that tier plugs in.
type ManagedSource interface {
	Managed(ctx context.Context) (Managed, error)
}

// Source gives the daemon the sets and settings it enforces.
type Source interface {
	// Load returns the snapshot in force. A file that failed is named in it,
	// with the content that stays in force instead.
	Load(ctx context.Context) (*Snapshot, error)
}

// FileState says what the store made of one file.
type FileState struct {
	Name     string   `json:"name"`
	Hash     string   `json:"hash,omitempty"` // sha256 of the file read; empty when there is none or it was not read
	From     string   `json:"from"`
	Held     []string `json:"held,omitempty"`     // parts of a hand edit that wait for `zoyya import`
	Import   string   `json:"import,omitempty"`   // when parts are held: the command a person runs to apply them
	Problems []string `json:"problems,omitempty"` // why the file, or its last good copy, was not used
}

func (f FileState) clone() FileState {
	f.Held, f.Problems = slices.Clone(f.Held), slices.Clone(f.Problems)
	return f
}

// clone copies what is tracked, so a change can be put back.
func (t tracked[T]) clone() tracked[T] {
	t.state = t.state.clone()
	return t
}

func (f FileState) equal(g FileState) bool {
	return f.Name == g.Name && f.Hash == g.Hash && f.From == g.From && f.Import == g.Import &&
		slices.Equal(f.Held, g.Held) && slices.Equal(f.Problems, g.Problems)
}

// Snapshot is one generation of what the daemon enforces. It is never
// changed: a reload makes a new one and swaps it in whole.
type Snapshot struct {
	gen      uint64
	local    rules.Set
	managed  rules.Set
	matcher  *rules.Matcher
	settings Settings
	files    []FileState
	rollback *rollback
}

// Generation counts the snapshots: each new one has the next number.
func (s *Snapshot) Generation() uint64 { return s.gen }

// Mode is the mode in force: the stricter of the local and the managed one,
// and silent-allow when neither sets one.
func (s *Snapshot) Mode() rules.Mode {
	m := StricterMode(s.local.Mode, s.managed.Mode)
	if m == "" {
		return rules.ModeSilentAllow
	}
	return m
}

// Local returns a copy of the person's rules in force.
func (s *Snapshot) Local() rules.Set { return cloneSet(s.local) }

// ManagedRules returns a copy of the managed rules in force.
func (s *Snapshot) ManagedRules() rules.Set { return cloneSet(s.managed) }

// Matcher decides connections with the local and the managed rules of this
// generation.
func (s *Snapshot) Matcher() *rules.Matcher { return s.matcher }

// Settings are the settings in force: config.toml with the managed values
// over it.
func (s *Snapshot) Settings() Settings { return s.settings }

// Files says what the store made of each file.
func (s *Snapshot) Files() []FileState {
	out := make([]FileState, len(s.files))
	for i, f := range s.files {
		out[i] = f.clone()
	}
	return out
}

// File returns the state of one file by its name.
func (s *Snapshot) File(name string) (FileState, bool) {
	for _, f := range s.files {
		if f.Name == name {
			return f.clone(), true
		}
	}
	return FileState{}, false
}

func cloneSet(s rules.Set) rules.Set {
	return rules.Set{Mode: s.Mode, Rules: slices.Clone(s.Rules)}
}

// format is how the store reads, writes and judges one kind of file.
type format[T any] struct {
	name    string
	max     int64
	parse   func([]byte) (T, error)
	marshal func(T) ([]byte, error)
	// split judges a hand edit: the content to apply and the parts held.
	split func(cur, next T) (T, []string)
	def   T
	// strict is the base when the earlier state is unknown: the last good
	// copy is there and cannot be used.
	strict T
	// kept turns the content in force into the last good copy, and into the
	// base a hand edit is judged against; nil keeps it as it is.
	kept func(s *Store, v T) T
	// ids names the parts of content read from the file that have no id,
	// keeping the id a like part of base has; nil names nothing.
	ids func(base, v T) T
}

var rulesFormat = format[rules.Set]{
	name: RulesFile, max: rules.MaxFileBytes,
	parse: rules.Parse, marshal: rules.Marshal, split: splitEdit, ids: nameRules,
	// silent-deny and no allow rule: nothing passes that no rule allows.
	strict: rules.Set{Mode: rules.ModeSilentDeny},
	kept: func(s *Store, v rules.Set) rules.Set {
		if s.rollback != nil {
			v.Mode = s.rollback.to
		}
		return v
	},
}

var settingsFormat = format[Settings]{
	name: SettingsFile, max: MaxSettingsBytes,
	parse:   ParseSettings,
	marshal: func(s Settings) ([]byte, error) { return MarshalSettings(s), nil },
	split:   splitSettings,
	strict:  strictSettings(),
}

// strictSettings are the settings when the earlier state is unknown: every
// switch that widens what passes or who sees it is off, that is every switch
// whose turning off is known to tighten (tightens). The other keys keep their
// defaults, and any change from them waits for the person.
func strictSettings() Settings {
	s := Settings{vals: map[string]Value{}}
	for _, k := range keys {
		if k.Kind == KindSwitch && !loosens(k.Name, Value{Text: "on"}, Value{Text: "off"}) {
			s.vals[k.Name] = Value{Text: "off"}
		}
	}
	return s
}

// tracked is what the store knows of one file.
type tracked[T any] struct {
	applied  T
	state    FileState
	stamp    stamp
	lastGood string // hash of the last good copy, "" when none is known
}

// Store reads, checks and writes the config files and holds the snapshot in
// force. Its methods are safe for concurrent use; reads of the snapshot never
// wait on a reload or a write.
type Store struct {
	dir, state string
	owner      uint32
	ranBefore  bool
	managedSrc ManagedSource
	manTimeout time.Duration
	now        func() time.Time
	record     Recorder
	fault      func(step string) error // tests only: a failure before a write step

	manAsked atomic.Uint64 // the number of the last question to the managed source

	mu         sync.Mutex      // one reload or write at a time
	keeping    map[string]bool // during a refresh: the files whose last good copy waits for the end
	rules      tracked[rules.Set]
	settings   tracked[Settings]
	managed    Managed
	manState   FileState
	manApplied uint64 // the number of the answer in force
	rollback   *rollback
	cur        atomic.Pointer[Snapshot]
	// beforeSwap, when set, runs before a new snapshot is put in force
	// (OnSwap).
	beforeSwap func(prev, next *Snapshot) (after func())
}

// ClosesFail tells whether putting next in force over prev turns the fail
// action closed: the mode whose fail state holds fails closed in next and
// did not in prev (or there was no prev). A block-all that waits for its
// confirmation keeps the fail state of the mode that comes back, so it
// closes only once confirmed.
func ClosesFail(prev, next *Snapshot) bool {
	closed := func(s *Snapshot) bool { return FailAction(ModeInForce(s.FailMode())) == "closed" }
	return closed(next) && (prev == nil || !closed(prev))
}

// OnSwap sets f to run before each new snapshot is put in force, under the
// store's lock: zoyyad closes the queue there before a strict mode is
// reported active. f returns what runs once the snapshot is in force, or
// nil. f must not call the store's writers.
func (s *Store) OnSwap(f func(prev, next *Snapshot) (after func())) {
	s.mu.Lock()
	s.beforeSwap = f
	s.mu.Unlock()
}

// managedAnswer is one answer of the managed source. seq numbers the
// question in the order the questions were asked.
type managedAnswer struct {
	seq uint64
	m   Managed
	err error
}

// askManaged asks the managed source for the policy, without the store's
// lock and within manTimeout, so a slow pull holds up no write. nil: there
// is no managed source. The answer carries the number of its question, so
// an answer that arrives after a newer one is not applied.
func (s *Store) askManaged(ctx context.Context) *managedAnswer {
	if s.managedSrc == nil {
		return nil
	}
	seq := s.manAsked.Add(1)
	ctx, cancel := context.WithTimeout(ctx, s.manTimeout)
	defer cancel()
	m, err := s.managedSrc.Managed(ctx)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return &managedAnswer{seq: seq, m: m, err: err}
}

// New makes the store, removes the temporary files an interrupted write of
// an earlier run left, and loads the files once. A file that fails does not
// fail New: the snapshot names it and holds the last good copy or the
// defaults. New fails only for options it cannot use and on a system the
// store does not support.
func New(ctx context.Context, opts Options) (*Store, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	if opts.Record == nil {
		return nil, errors.New("no recorder: a change no command makes needs its audit row")
	}
	dir, err := resolveDir(opts.Paths.Dir)
	if err != nil {
		return nil, fmt.Errorf("config folder: %w", err)
	}
	state, err := resolveDir(opts.Paths.State)
	if err != nil {
		return nil, fmt.Errorf("state folder: %w", err)
	}
	s := &Store{dir: dir, state: state, owner: opts.Owner, ranBefore: opts.RanBefore, managedSrc: opts.Managed,
		manTimeout: opts.managedTimeout, now: opts.now, record: opts.Record}
	if s.manTimeout <= 0 {
		s.manTimeout = ManagedTimeout
	}
	if s.now == nil {
		s.now = time.Now
	}
	ma := s.askManaged(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	// What a write of an earlier run left behind. A file that stays is named
	// by Leftovers.
	s.leftovers(true)
	s.refresh(ctx, true, true, ma)
	return s, nil
}

// Current returns the snapshot in force. It never waits.
func (s *Store) Current() *Snapshot { return s.cur.Load() }

// Load returns the snapshot in force; it is the Source of the local files.
func (s *Store) Load(context.Context) (*Snapshot, error) { return s.Current(), nil }

// Reload reads every file again, whatever its stamp, and swaps in a new
// snapshot when anything changed. It is what SIGHUP does.
func (s *Store) Reload(ctx context.Context) *Snapshot {
	ma := s.askManaged(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh(ctx, false, true, ma)
	return s.Current()
}

// Run looks at the files every interval (2 seconds when it is 0 or less) and
// reads them all at once on each value from wake, until ctx ends.
func (s *Store) Run(ctx context.Context, every time.Duration, wake <-chan os.Signal) {
	if every <= 0 {
		every = pollEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ma := s.askManaged(ctx)
			s.mu.Lock()
			s.refresh(ctx, false, false, ma)
			s.mu.Unlock()
		case <-wake:
			s.Reload(ctx)
		}
	}
}

// refresh loads what changed and swaps in a new snapshot when anything did.
// start judges the files against the last good copies; force reads files
// whose stamp did not change; ma is the managed source's answer, asked for
// before the lock. Each change it takes is recorded first (recordFile); the
// last good copies are written at the end, from what is in force then. The
// caller holds s.mu.
func (s *Store) refresh(ctx context.Context, start, force bool, ma *managedAnswer) {
	s.keeping = map[string]bool{}
	prev, prevRollback := s.rules.clone(), s.rollback
	if s.expireRollback() {
		recorded := true
		recordFile(ctx, s, &s.rules, rulesFormat, ByDaemon, CommandRollback, prev.applied, func() {
			// The mode does not come back yet; the next look tries again.
			s.rules, s.rollback, recorded = prev, prevRollback, false
		})
		// A file with parts held for an import is left as it is: writing
		// it back would erase them.
		if recorded && len(s.rules.state.Held) == 0 {
			s.writeBack()
		}
	}

	before := s.rules.applied
	rulesChanged, base, haveBase := load(s, &s.rules, rulesFormat, start, force)
	if rulesChanged {
		if start {
			before = startBase(rulesFormat, base, haveBase)
		}
		recordFile(ctx, s, &s.rules, rulesFormat, ByFile, CommandHandEdit, before, nil)
		// The wait starts before writeIDs: its write puts a snapshot in
		// force, and a block-all in it must already wait for its
		// confirmation.
		switch {
		case s.rollback != nil:
			s.settleRollback()
		case haveBase:
			s.startRollback(base)
		}
		s.writeIDs()
	}

	beforeSettings := s.settings.applied
	if c, base, haveBase := load(s, &s.settings, settingsFormat, start, force); c {
		if start {
			beforeSettings = startBase(settingsFormat, base, haveBase)
		}
		recordFile(ctx, s, &s.settings, settingsFormat, ByFile, CommandHandEdit, beforeSettings, nil)
	}

	beforeManaged, beforeManState := s.managed, s.manState.clone()
	if s.refreshManaged(ma) {
		s.recordManaged(ctx, beforeManaged, beforeManState)
	}

	keep := s.keeping
	s.keeping = nil
	if keep[RulesFile] {
		s.rules.state.Problems = append(s.rules.state.Problems, keepLastGood(s, &s.rules, rulesFormat)...)
	}
	if keep[SettingsFile] {
		s.settings.state.Problems = append(s.settings.state.Problems, keepLastGood(s, &s.settings, settingsFormat)...)
	}
	if s.differs(s.cur.Load()) {
		s.publish()
	}
}

// startBase is what was in force before a start: the base the files were
// judged against, or the defaults on a first start.
func startBase[T any](f format[T], base T, haveBase bool) T {
	if haveBase {
		return base
	}
	return f.def
}

func (s *Store) lastGoodDir() string { return filepath.Join(s.state, LastGoodDir) }

// load reloads one file and decides what is in force. It reports whether the
// state of the file or the content in force changed, and the base the file
// was judged against. The caller holds s.mu.
func load[T any](s *Store, t *tracked[T], f format[T], start, force bool) (changed bool, base T, haveBase bool) {
	if !force && !start {
		if st, ok := statFile(s.dir, f.name); ok && st.same(t.stamp) {
			return false, base, false
		}
	}
	r := readFile(s.dir, s.dir, f.name, f.max, s.owner)
	t.stamp = r.stamp
	if !start && r.err == nil && !r.absent && r.hash == t.state.Hash {
		return false, base, false
	}
	old, oldApplied := t.state.clone(), contentHash(f, t.applied)

	// The base a hand edit is judged against: the content in force, or at
	// start the last good copy. Only a first start, with no copy at all, has
	// no base, and its file applies whole: the installer writes the copy. A
	// missing copy where zoyyad ran before (Options.RanBefore) counts as a
	// copy that cannot be used, not as a first start. A
	// copy that is there and cannot be used leaves the earlier state unknown,
	// so the base is the strictest content: spoiling the copy never lets a
	// hand edit loosen. While block-all waits for its confirmation, the
	// content in force counts with the mode that comes back (f.kept), as the
	// last good copy holds it.
	base, haveBase = t.applied, !start
	if !start && f.kept != nil {
		base = f.kept(s, base)
	}
	baseFrom := FromKept
	var problems []string
	if start {
		lg := readFile(s.lastGoodDir(), s.state, f.name, f.max, s.owner)
		v, err := f.def, lg.err
		if err == nil && !lg.absent {
			v, err = f.parse(lg.data)
		}
		if err == nil && lg.absent && s.ranBefore {
			err = errCopyMissing
		}
		switch {
		case err != nil:
			problems = append(problems, "last good copy not used, so the earlier state is unknown and the strictest one is the base: "+err.Error())
			base, haveBase, baseFrom = f.strict, true, FromStrict
		case !lg.absent:
			base, haveBase, baseFrom, t.lastGood = v, true, FromLastGood, lg.hash
		}
	}

	next, err := f.def, r.err
	if err == nil && !r.absent {
		next, err = f.parse(r.data)
	}

	st := FileState{Name: f.name, Hash: r.hash, Problems: problems}
	switch {
	case err != nil:
		st.Problems = append(st.Problems, err.Error())
		switch {
		case !start:
			st.From = FromKept
		case haveBase:
			t.applied, st.From = base, baseFrom
		default:
			t.applied, st.From = f.def, FromDefault
		}
	case !haveBase:
		t.applied, st.From = next, FromFile
	default:
		t.applied, st.Held = f.split(base, next)
		st.From = FromFile
	}
	if st.From == FromFile && f.ids != nil {
		t.applied = f.ids(base, t.applied)
	}
	if r.absent && err == nil && len(st.Held) == 0 {
		st.From = FromDefault
	}
	st.Import = s.importHint(f.name, st.Held)
	st.Problems = append(st.Problems, keepLastGood(s, t, f)...)
	t.state = st
	changed = start || !st.equal(old) || contentHash(f, t.applied) != oldApplied
	return changed, base, haveBase
}

// importHint is the command a person runs to apply the held parts of a file,
// or "" when nothing is held. `status` and `doctor` print it.
func (s *Store) importHint(name string, held []string) string {
	if len(held) == 0 {
		return ""
	}
	return "sudo zoyya import " + filepath.Join(s.dir, name)
}

// contentHash names content by the bytes it writes.
func contentHash[T any](f format[T], v T) string {
	data, err := f.marshal(v)
	if err != nil {
		return ""
	}
	return hashOf(data)
}

// keepLastGood writes the content in force as the last good copy when it
// differs from the copy there, and says why when it could not. During a
// refresh it only marks the file: the copy is written at the end, after the
// change was recorded, so a change held for its row never reaches the copy.
func keepLastGood[T any](s *Store, t *tracked[T], f format[T]) []string {
	if s.keeping != nil {
		s.keeping[f.name] = true
		return nil
	}
	v := t.applied
	if f.kept != nil {
		v = f.kept(s, v)
	}
	data, err := f.marshal(v)
	if err != nil {
		return []string{"last good copy not written: " + err.Error()}
	}
	h := hashOf(data)
	if h == t.lastGood {
		return nil
	}
	err = makeDir(s.state, s.state, 0o700, s.owner)
	if err == nil {
		err = makeDir(s.lastGoodDir(), s.state, 0o700, s.owner)
	}
	if err == nil {
		err = writeFile(s.lastGoodDir(), s.state, f.name, data, 0o600, s.owner, nil)
	}
	if err != nil && !errors.Is(err, errNotFlushed) {
		return []string{"last good copy not written: " + err.Error()}
	}
	t.lastGood = h
	return nil
}

// refreshManaged takes the managed source's answer. A policy that fails
// leaves the one in force: management never fails open. An answer to a
// question older than the one in force is dropped: two questions can be in
// flight at once, and the older answer may come last. The caller holds s.mu.
func (s *Store) refreshManaged(ma *managedAnswer) bool {
	if ma == nil || ma.seq <= s.manApplied {
		return false
	}
	s.manApplied = ma.seq
	old := s.manState.clone()
	st := FileState{Name: ManagedName, From: FromFile}
	m, err := ma.m, ma.err
	var h string
	if err == nil {
		h, err = checkManaged(m)
	}
	if err != nil {
		st.From, st.Hash = FromKept, old.Hash
		st.Problems = []string{"the managed policy in force stays: " + err.Error()}
	} else {
		st.Hash = h
		s.managed = Managed{Rules: cloneSet(m.Rules), Settings: maps.Clone(m.Settings)}
	}
	s.manState = st
	return !st.equal(old)
}

// checkManaged checks a managed policy and returns its hash.
func checkManaged(m Managed) (string, error) {
	for i := range m.Rules.Rules {
		if m.Rules.Rules[i].Origin != rules.OriginManaged {
			return "", fmt.Errorf("rule %d is not of origin managed", i+1)
		}
	}
	data, err := rules.Marshal(m.Rules)
	if err != nil {
		return "", err
	}
	var st Settings
	for _, k := range slices.Sorted(maps.Keys(m.Settings)) {
		if st, err = st.With(k, m.Settings[k]); err != nil {
			return "", err
		}
	}
	return hashOf(append(append(data, 0), MarshalSettings(st)...)), nil
}

// publish swaps in a new snapshot from the content in force. The caller holds
// s.mu.
func (s *Store) publish() {
	prev := s.cur.Load()
	m, err := rules.NewMatcher(s.rules.applied, s.managed.Rules)
	if err != nil {
		// Each set passed its own check, so this is a broken invariant. The
		// generation in force stays; at start the local set runs alone.
		if prev != nil {
			return
		}
		if m, err = rules.NewMatcher(s.rules.applied); err != nil {
			m, _ = rules.NewMatcher()
		}
	}
	snap := &Snapshot{
		gen:      1,
		local:    cloneSet(s.rules.applied),
		managed:  cloneSet(s.managed.Rules),
		matcher:  m,
		settings: effective(s.settings.applied, s.managed.Settings),
		files:    s.files(),
	}
	if s.rollback != nil {
		rb := *s.rollback
		snap.rollback = &rb
	}
	if prev != nil {
		snap.gen = prev.gen + 1
	}
	if s.beforeSwap != nil {
		if after := s.beforeSwap(prev, snap); after != nil {
			defer after()
		}
	}
	s.cur.Store(snap)
}

// files is the state of each file, as a snapshot names them. The caller
// holds s.mu.
func (s *Store) files() []FileState {
	files := []FileState{s.rules.state.clone(), s.settings.state.clone()}
	if s.managedSrc != nil {
		files = append(files, s.manState.clone())
	}
	return files
}

// effective lays the managed values over the local ones and locks them.
func effective(local Settings, managed map[string]Value) Settings {
	vals := make(map[string]Value, len(local.vals)+len(managed))
	for k, v := range local.vals {
		vals[k] = v.clone()
	}
	var locked map[string]bool
	for k, v := range managed {
		if locked == nil {
			locked = map[string]bool{}
		}
		vals[k], locked[k] = v.clone(), true
	}
	return Settings{vals: vals, locked: locked}
}

// WriteRules replaces rules.toml with set. base is the hash of the file the
// change was planned against; when the file changed since, the write is
// refused with RULE_CHANGED. BaseAbsent is the base of a file that was not
// there. An empty base checks nothing. The caller calls it inside
// store.Change, so the audit row is written before the change.
func (s *Store) WriteRules(_ context.Context, set rules.Set, base string) (*Snapshot, error) {
	for i := range set.Rules {
		if set.Rules[i].Origin != rules.OriginLocal {
			return nil, fmt.Errorf("rule %d: %w: managed rules are not written here", i+1, ErrManagedLocked)
		}
	}
	data, err := rules.Marshal(set)
	if err != nil {
		return nil, out.Errf(out.RuleInvalid, "", "%v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Only a write that sets another mode ends a block-all that waits for its
	// confirmation. A rule write that keeps block-all does not confirm it:
	// otherwise any change-tier write in the window would lock the network.
	// A write that turns block-all on waits for its confirmation, as a hand
	// edit does: the mode before comes back after RollbackAfter. The wait
	// starts before the write, so the copy kept is the mode to go back to.
	rb := s.rollback
	switch {
	case set.Mode != rules.ModeBlockAll:
		s.rollback = nil
	case s.rollback == nil && s.rules.applied.Mode != rules.ModeBlockAll:
		s.rollback = &rollback{to: s.rules.applied.Mode, deadline: s.now().Add(RollbackAfter)}
	}
	snap, err := commit(s, &s.rules, rulesFormat, data, base)
	if err != nil {
		s.rollback = rb
	}
	return snap, err
}

// WriteSettings replaces config.toml with next, which may come from the
// snapshot's Settings. base works as in WriteRules. A key the managed tier
// sets cannot change: next must hold the managed value or the local one, and
// the local one is what is written. The caller calls it inside store.Change,
// as WriteRules.
func (s *Store) WriteSettings(_ context.Context, next Settings, base string) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vals := maps.Clone(next.vals)
	if vals == nil {
		vals = map[string]Value{}
	}
	for k, mv := range s.managed.Settings {
		nv, _ := next.Get(k)
		lv, _ := s.settings.applied.Get(k)
		if !nv.equal(mv) && !nv.equal(lv) {
			return nil, fmt.Errorf("%s: %w", k, ErrManagedLocked)
		}
		delete(vals, k)
		if v, ok := s.settings.applied.vals[k]; ok {
			vals[k] = v
		}
	}
	return commit(s, &s.settings, settingsFormat, MarshalSettings(Settings{vals: vals}), base)
}

// commit writes data as the file of f and puts it in force. The caller holds
// s.mu.
func commit[T any](s *Store, t *tracked[T], f format[T], data []byte, base string) (*Snapshot, error) {
	v, err := f.parse(data)
	if err != nil {
		return nil, out.Errf(out.ConfigInvalid, "", "%v", err)
	}
	if base != "" {
		r := readFile(s.dir, s.dir, f.name, f.max, s.owner)
		if r.err != nil {
			return nil, out.Errf(out.ConfigInvalid, "", "%v", r.err)
		}
		if (base == BaseAbsent) != r.absent || (!r.absent && r.hash != base) {
			return nil, out.Errf(out.RuleChanged, "plan the change again against the file as it is now",
				"%s changed since the change was planned", f.name)
		}
	}
	if err := makeDir(s.dir, s.dir, 0o755, s.owner); err != nil {
		return nil, err
	}
	var problems []string
	if err := writeFile(s.dir, s.dir, f.name, data, 0o644, s.owner, s.fault); err != nil {
		if !errors.Is(err, errNotFlushed) {
			return nil, err
		}
		// The new file is in place: the change stands.
		problems = append(problems, err.Error())
	}
	t.applied = v
	t.stamp, _ = statFile(s.dir, f.name)
	st := FileState{Name: f.name, Hash: hashOf(data), From: FromFile, Problems: problems}
	st.Problems = append(st.Problems, keepLastGood(s, t, f)...)
	t.state = st
	s.publish()
	return s.Current(), nil
}
