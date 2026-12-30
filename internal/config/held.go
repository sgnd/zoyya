package config

import (
	"fmt"
	"path/filepath"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// HeldPlan is a hand-edited file with parts held, planned to be put in force
// whole: what `zoyya import` of that file applies once a person confirmed
// it. The changes are against the content in force, so the person is told
// what moves, not only what the edit names.
type HeldPlan struct {
	// SettingChange writes the file as it is now; ApplyChange refuses it
	// with RULE_CHANGED when the file moved since.
	SettingChange
	Path  string   // the file
	Parts []string // the held parts, as FileState.Held names them
	// OldMode and NewMode differ when the edit changes the mode.
	OldMode, NewMode rules.Mode
	// Added are the rules the edit adds, numbered as in the file; Removed
	// are the ones it takes out, numbered as in force. A changed rule is in
	// both.
	Added, Removed []rules.RuleRef
	// Settings are the keys the edit changes; each holds only Key, Old, New
	// and Loosens.
	Settings []SettingChange
}

// After is snap as it will be with the rules and the mode of the plan in
// force, for a check that has to judge them before they are.
func (p HeldPlan) After(snap *Snapshot) (*Snapshot, error) {
	next := *snap
	if p.File != RulesFile {
		return &next, nil
	}
	m, err := rules.NewMatcher(p.rules, snap.managed)
	if err != nil {
		return nil, err
	}
	next.local, next.matcher = cloneSet(p.rules), m
	return &next, nil
}

// PlanHeld plans the import of the held parts of the file name, RulesFile or
// SettingsFile. The store reads the file itself, after the trust check, so
// what is planned is what the file in the config folder says and never what
// a caller sent. The errors are *out.Error, or match ErrManagedLocked. The
// caller judges the tier: every held part loosens, so it is a person's.
func (s *Store) PlanHeld(name string) (HeldPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case RulesFile:
		return s.planHeldRules()
	case SettingsFile:
		return s.planHeldSettings()
	}
	return HeldPlan{}, out.Usage("only %s and %s can hold parts of a hand edit", RulesFile, SettingsFile)
}

func (s *Store) planHeldRules() (HeldPlan, error) {
	next, base, err := readHeld(s, &s.rules, rulesFormat)
	if err != nil {
		return HeldPlan{}, err
	}
	cur := s.rules.applied
	next = nameRules(cur, next)
	p := HeldPlan{
		SettingChange: SettingChange{Key: "rules", File: RulesFile, Base: base, Loosens: true, rules: next},
		Path:          filepath.Join(s.dir, RulesFile), Parts: s.rules.state.clone().Held,
		OldMode: modeOrDefault(cur.Mode), NewMode: modeOrDefault(next.Mode),
	}
	p.Added, p.Removed = rulesNotIn(cur, next), rulesNotIn(next, cur)
	return p, nil
}

func (s *Store) planHeldSettings() (HeldPlan, error) {
	next, base, err := readHeld(s, &s.settings, settingsFormat)
	if err != nil {
		return HeldPlan{}, err
	}
	p := HeldPlan{
		SettingChange: SettingChange{Key: "settings", File: SettingsFile, Base: base, Loosens: true, settings: next},
		Path:          filepath.Join(s.dir, SettingsFile), Parts: s.settings.state.clone().Held,
	}
	for _, k := range keys {
		ov, _ := s.settings.applied.Get(k.Name)
		nv, _ := next.Get(k.Name)
		if ov.equal(nv) {
			continue
		}
		// WriteSettings refuses it too; said here, no person is asked first.
		if mv, ok := s.managed.Settings[k.Name]; ok && !nv.equal(mv) {
			return HeldPlan{}, fmt.Errorf("%s: %w", k.Name, ErrManagedLocked)
		}
		p.Settings = append(p.Settings, SettingChange{Key: k.Name, Old: ov, New: nv, Loosens: loosens(k.Name, ov, nv)})
	}
	return p, nil
}

// readHeld reads the file of f, which has parts held, and returns its
// content and the base of a write over it. A file that is not the one the
// store judged is refused: its held parts are not known yet.
func readHeld[T any](s *Store, t *tracked[T], f format[T]) (T, string, error) {
	var none T
	if len(t.state.Held) == 0 {
		return none, "", out.Usage("no part of %s is held", f.name).
			WithHint("run `zoyya config show` to see what each file holds")
	}
	r := readFile(s.dir, s.dir, f.name, f.max, s.owner)
	if r.err != nil {
		return none, "", out.Errf(out.ConfigInvalid, "fix the file (`zoyya doctor` names the fault), then run it again", "%v", r.err)
	}
	if r.hash != t.state.Hash {
		return none, "", out.Errf(out.RuleChanged, "wait a few seconds until zoyyad read the file again, then run it again",
			"%s changed since zoyyad read it", f.name)
	}
	if r.absent {
		return f.def, BaseAbsent, nil // the edit removed the file
	}
	v, err := f.parse(r.data)
	if err != nil {
		return none, "", out.Errf(out.ConfigInvalid, "fix the file (`zoyya doctor` names the fault), then run it again", "%v", err)
	}
	return v, r.hash, nil
}

// rulesNotIn returns the rules of b that a does not hold, by their content
// (ruleKey), each with its number in b.
func rulesNotIn(a, b rules.Set) []rules.RuleRef {
	have := map[string]int{}
	for _, r := range a.Rules {
		have[ruleKey(r)]++
	}
	var refs []rules.RuleRef
	for i, r := range b.Rules {
		k := ruleKey(r)
		if have[k] > 0 {
			have[k]--
			continue
		}
		refs = append(refs, rules.RuleRef{Origin: r.Origin, Number: i + 1, Rule: r})
	}
	return refs
}

// modeOrDefault is m, or silent-allow for a file that sets no mode.
func modeOrDefault(m rules.Mode) rules.Mode {
	if m == "" {
		return rules.ModeSilentAllow
	}
	return m
}
