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
)

// ErrManagedLocked is the refusal of a local write to what the managed tier
// sets: its rules, and the settings it locks.
var ErrManagedLocked = errors.New("set by the managed policy")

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
	Problems []string `json:"problems,omitempty"` // why the file, or its last good copy, was not used
}

func (f FileState) clone() FileState {
	f.Held, f.Problems = slices.Clone(f.Held), slices.Clone(f.Problems)
	return f
}

func (f FileState) equal(g FileState) bool {
	return f.Name == g.Name && f.Hash == g.Hash && f.From == g.From &&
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
}

var rulesFormat = format[rules.Set]{
	name: RulesFile, max: rules.MaxFileBytes,
	parse: rules.Parse, marshal: rules.Marshal, split: splitEdit,
}

var settingsFormat = format[Settings]{
	name: SettingsFile, max: MaxSettingsBytes,
	parse:   ParseSettings,
	marshal: func(s Settings) ([]byte, error) { return MarshalSettings(s), nil },
	split:   splitSettings,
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
	managedSrc ManagedSource
	fault      func(step string) error // tests only: a failure before a write step

	mu       sync.Mutex // one reload or write at a time
	rules    tracked[rules.Set]
	settings tracked[Settings]
	managed  Managed
	manState FileState
	cur      atomic.Pointer[Snapshot]
}

// New makes the store and loads the files once. A file that fails does not
// fail New: the snapshot names it and holds the last good copy or the
// defaults. New fails only for options it cannot use and on a system the
// store does not support.
func New(ctx context.Context, opts Options) (*Store, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	dir, err := resolveDir(opts.Paths.Dir)
	if err != nil {
		return nil, fmt.Errorf("config folder: %w", err)
	}
	state, err := resolveDir(opts.Paths.State)
	if err != nil {
		return nil, fmt.Errorf("state folder: %w", err)
	}
	s := &Store{dir: dir, state: state, owner: opts.Owner, managedSrc: opts.Managed}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh(ctx, true, true)
	return s, nil
}

// Current returns the snapshot in force. It never waits.
func (s *Store) Current() *Snapshot { return s.cur.Load() }

// Load returns the snapshot in force; it is the Source of the local files.
func (s *Store) Load(context.Context) (*Snapshot, error) { return s.Current(), nil }

// Reload reads every file again, whatever its stamp, and swaps in a new
// snapshot when anything changed. It is what SIGHUP does.
func (s *Store) Reload(ctx context.Context) *Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh(ctx, false, true)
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
			s.mu.Lock()
			s.refresh(ctx, false, false)
			s.mu.Unlock()
		case <-wake:
			s.Reload(ctx)
		}
	}
}

// refresh loads what changed and swaps in a new snapshot when anything did.
// start judges the files against the last good copies; force reads files
// whose stamp did not change. The caller holds s.mu.
func (s *Store) refresh(ctx context.Context, start, force bool) {
	changed := load(s, &s.rules, rulesFormat, start, force)
	if load(s, &s.settings, settingsFormat, start, force) {
		changed = true
	}
	if s.refreshManaged(ctx) {
		changed = true
	}
	if changed || s.cur.Load() == nil {
		s.publish()
	}
}

func (s *Store) lastGoodDir() string { return filepath.Join(s.state, LastGoodDir) }

// load reloads one file and decides what is in force. It reports whether the
// state of the file or the content in force changed. The caller holds s.mu.
func load[T any](s *Store, t *tracked[T], f format[T], start, force bool) bool {
	if !force && !start {
		if st, ok := statFile(s.dir, f.name); ok && st.same(t.stamp) {
			return false
		}
	}
	r := readFile(s.dir, s.dir, f.name, f.max, s.owner)
	t.stamp = r.stamp
	if !start && r.err == nil && !r.absent && r.hash == t.state.Hash {
		return false
	}
	old, oldApplied := t.state.clone(), contentHash(f, t.applied)

	// The base a hand edit is judged against: the content in force, or at
	// start the last good copy. A file read before the daemon has ever kept
	// a copy has no base and applies whole.
	base, haveBase := t.applied, !start
	var problems []string
	if start {
		lg := readFile(s.lastGoodDir(), s.state, f.name, f.max, s.owner)
		switch {
		case lg.err != nil:
			problems = append(problems, "last good copy not used: "+lg.err.Error())
		case !lg.absent:
			if v, err := f.parse(lg.data); err != nil {
				problems = append(problems, "last good copy not used: "+err.Error())
			} else {
				base, haveBase, t.lastGood = v, true, lg.hash
			}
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
			t.applied, st.From = base, FromLastGood
		default:
			t.applied, st.From = f.def, FromDefault
		}
	case !haveBase:
		t.applied, st.From = next, FromFile
	default:
		t.applied, st.Held = f.split(base, next)
		st.From = FromFile
	}
	if r.absent && err == nil && len(st.Held) == 0 {
		st.From = FromDefault
	}
	st.Problems = append(st.Problems, keepLastGood(s, t, f)...)
	t.state = st
	return start || !st.equal(old) || contentHash(f, t.applied) != oldApplied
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
// differs from the copy there, and says why when it could not.
func keepLastGood[T any](s *Store, t *tracked[T], f format[T]) []string {
	data, err := f.marshal(t.applied)
	if err != nil {
		return []string{"last good copy not written: " + err.Error()}
	}
	h := hashOf(data)
	if h == t.lastGood {
		return nil
	}
	err = makeDir(s.state, s.state, 0o755, s.owner)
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

// refreshManaged asks the managed source for the policy. A policy that fails
// leaves the one in force: management never fails open. The caller holds s.mu.
func (s *Store) refreshManaged(ctx context.Context) bool {
	if s.managedSrc == nil {
		return false
	}
	old := s.manState.clone()
	st := FileState{Name: ManagedName, From: FromFile}
	m, err := s.managedSrc.Managed(ctx)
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
		files:    []FileState{s.rules.state.clone(), s.settings.state.clone()},
	}
	if s.managedSrc != nil {
		snap.files = append(snap.files, s.manState.clone())
	}
	if prev != nil {
		snap.gen = prev.gen + 1
	}
	s.cur.Store(snap)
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
// refused with RULE_CHANGED. An empty base checks nothing. The caller writes
// the audit row first.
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
	return commit(s, &s.rules, rulesFormat, data, base)
}

// WriteSettings replaces config.toml with next, which may come from the
// snapshot's Settings. base works as in WriteRules. A key the managed tier
// sets cannot change: next must hold the managed value or the local one, and
// the local one is what is written.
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
		if r.hash != base {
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
