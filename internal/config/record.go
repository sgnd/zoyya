package config

import (
	"bytes"
	"context"
	"maps"
	"slices"
)

// Who makes a change that no command makes, as the audit names it.
const (
	ByFile   = "file"   // a hand edit of a file
	ByDaemon = "daemon" // the block-all rollback and a managed policy
)

// The commands the audit names for those changes.
const (
	CommandHandEdit = "hand edit"
	CommandRollback = "block-all rollback"
	CommandManaged  = "managed policy"
)

// Change is one change of what is in force that no command makes: a hand
// edit of a file taken at start, at a look or on SIGHUP; the block-all
// rollback; a new managed policy. The store hands it to Options.Record
// before it takes effect.
type Change struct {
	By      string   // ByFile or ByDaemon
	Command string   // CommandHandEdit, CommandRollback or CommandManaged
	File    string   // RulesFile, SettingsFile or ManagedName
	Held    []string // parts of a hand edit that wait for `zoyya import`
	Before  string   // hash of the content in force before the change
	After   string   // hash of the content in force after it
}

// Recorder writes the audit row of a change and returns when it is on disk.
// An error means the row was not written.
type Recorder func(ctx context.Context, c Change) error

// The starts of the problems a file state names when the row of its change
// was not written.
const (
	ProblemUnrecorded = "in force without its audit row: "
	ProblemHeld       = "not in force, its audit row was not written: "
)

// recordFile hands the change of one file, from before to what is in force
// now, to the recorder. Nothing in force changed: no row. When the row is
// not written, a change that tightens stays in force and its state says so.
// One that loosens is held: hold puts it back, or, when hold is nil, only
// the parts of it that tighten stay in force and the rest wait for `zoyya
// import` like the held parts of a hand edit. The caller holds s.mu.
func recordFile[T any](ctx context.Context, s *Store, t *tracked[T], f format[T], by, command string, before T, hold func()) {
	after := t.applied
	bh, ah := contentHash(f, before), contentHash(f, after)
	if bh == ah {
		return
	}
	err := s.record(ctx, Change{By: by, Command: command, File: f.name, Held: slices.Clone(t.state.Held), Before: bh, After: ah})
	if err == nil {
		return
	}
	partial, more := f.split(before, after)
	if len(more) == 0 {
		addProblem(&t.state, ProblemUnrecorded+err.Error())
		return
	}
	if hold != nil {
		hold()
	} else {
		t.applied = partial
		t.state.Held = append(t.state.Held, more...)
		t.state.Import = s.importHint(f.name, t.state.Held)
	}
	addProblem(&t.state, ProblemHeld+err.Error())
}

// recordManaged hands a new managed policy to the recorder. When its row is
// not written, a policy that loosens is held: the one before stays in force,
// and the next answer of the source tries again. The caller holds s.mu.
func (s *Store) recordManaged(ctx context.Context, before Managed, beforeState FileState) {
	if s.manState.From != FromFile || s.manState.Hash == beforeState.Hash {
		return
	}
	err := s.record(ctx, Change{By: ByDaemon, Command: CommandManaged, File: ManagedName,
		Before: beforeState.Hash, After: s.manState.Hash})
	if err == nil {
		return
	}
	if managedTightens(before, s.managed, s.settings.applied) {
		addProblem(&s.manState, ProblemUnrecorded+err.Error())
		return
	}
	s.managed = before
	s.manState = beforeState.clone()
	s.manState.Name = ManagedName
	if s.manState.From == "" {
		s.manState.From = FromDefault
	}
	addProblem(&s.manState, ProblemHeld+err.Error())
}

// managedTightens reports whether the policy after holds back at least what
// the one before did, over the local settings.
func managedTightens(before, after Managed, local Settings) bool {
	if _, held := splitEdit(before.Rules, after.Rules); len(held) > 0 {
		return false
	}
	_, held := splitSettings(effective(local, before.Settings), effective(local, after.Settings))
	return len(held) == 0
}

// addProblem adds p to the state once: a change that keeps failing does not
// grow the list.
func addProblem(st *FileState, p string) {
	if !slices.Contains(st.Problems, p) {
		st.Problems = append(st.Problems, p)
	}
}

// differs reports whether what is in force differs from the snapshot prev.
// The caller holds s.mu.
func (s *Store) differs(prev *Snapshot) bool {
	if prev == nil {
		return true
	}
	if contentHash(rulesFormat, prev.local) != contentHash(rulesFormat, s.rules.applied) ||
		contentHash(rulesFormat, prev.managed) != contentHash(rulesFormat, s.managed.Rules) {
		return true
	}
	next := effective(s.settings.applied, s.managed.Settings)
	if !bytes.Equal(MarshalSettings(prev.settings), MarshalSettings(next)) || !maps.Equal(prev.settings.locked, next.locked) {
		return true
	}
	files := s.files()
	if len(files) != len(prev.files) {
		return true
	}
	for i := range files {
		if !files[i].equal(prev.files[i]) {
			return true
		}
	}
	switch {
	case (prev.rollback == nil) != (s.rollback == nil):
		return true
	case s.rollback != nil:
		return prev.rollback.to != s.rollback.to || !prev.rollback.deadline.Equal(s.rollback.deadline)
	}
	return false
}
