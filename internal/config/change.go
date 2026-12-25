package config

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// modes are the values of the mode, loosest first. mode lives in rules.toml.
var modes = []rules.Mode{rules.ModeSilentAllow, rules.ModeSilentDeny, rules.ModeAsk, rules.ModeBlockAll}

// ParseMode reads the text of a mode. The empty text is not a mode here: a
// file without a mode runs silent-allow, but a change names one.
func ParseMode(text string) (rules.Mode, bool) {
	for _, m := range modes {
		if string(m) == text {
			return m, true
		}
	}
	return "", false
}

// ModeLoosens reports whether a change of mode from old to next needs the
// person: every change that is not a stricter mode, and a change into
// silent-deny or block-all always, because it cuts the network for every
// program, as a wide deny rule does. A mode that stays is no change.
func ModeLoosens(old, next rules.Mode) bool {
	if modeStrictness(old) == modeStrictness(next) {
		return false
	}
	return next == rules.ModeBlockAll || next == rules.ModeSilentDeny || modeStrictness(next) < modeStrictness(old)
}

// modeReleases are the releases that first carry the modes this release
// does not: ask. Until then silent-allow decides every connection when the
// files name it.
var modeReleases = map[rules.Mode]string{
	rules.ModeAsk: "v0.4.0",
}

// ModeRelease returns the release that first carries mode m, or "" for a
// mode that is built.
func ModeRelease(m rules.Mode) string { return modeReleases[m] }

// keysNotBuilt are the keys of config.toml whose behaviour this release does
// not carry: the sensor asks nothing, and no encrypted resolver runs. The store keeps their values, so a hand edit is not lost, but nothing
// reads them: `config set` refuses them and every answer says they are not
// in force.
var keysNotBuilt = map[string]bool{
	"ask-scope":        true,
	"allow-platform":   true,
	"allow-installed":  true,
	"allow-simulators": true,
	"make-rules":       true,
	"unknown-network":  true,
	"dns.resolver":     true,
	"dns.fallback":     true,
	"dns.except":       true,
}

// NotInForceText is how every answer marks a stored value that nothing
// applies yet.
const NotInForceText = "stored, not in force: Coming soon"

// KeyInForce reports whether this release applies the setting key. mode is
// in force when the mode the files name is built.
func KeyInForce(key string) bool { return !keysNotBuilt[key] }

// ModeInForce is the mode that decides connections when the files name m:
// m itself when it is built, else silent-allow. The empty mode stays empty.
func ModeInForce(m rules.Mode) rules.Mode {
	if ModeRelease(m) != "" {
		return rules.ModeSilentAllow
	}
	return m
}

// FailAction says what the sensor does with a connection when zoyyad does
// not answer, as the design states it for each mode: "closed" for
// silent-deny and block-all, "open" for silent-allow and ask.
func FailAction(m rules.Mode) string {
	switch m {
	case rules.ModeSilentDeny, rules.ModeBlockAll:
		return "closed"
	}
	return "open"
}

// SettingChange is one `config set`, planned against one snapshot so that its
// tier and its write are about the same state. A change is never changed.
type SettingChange struct {
	Key string
	Old Value // the value in force
	New Value
	// Same: New is the value in force, so there is nothing to write.
	Same bool
	// Loosens: the change is not known to tighten, so it needs the person.
	Loosens bool
	// Confirm: the change is `config set mode block-all` while block-all
	// waits for its confirmation; it ends the wait and writes nothing.
	Confirm bool
	// File is the file the change writes: rules.toml for the mode, else
	// config.toml.
	File string
	// Base is the hash of that file in the snapshot the change was planned
	// against, or BaseAbsent when there was no file; the write is refused
	// when the file moved since.
	Base string

	settings Settings
	rules    rules.Set
}

// PlanChange plans the change of key to the text a person typed. A list key
// takes names separated by commas, and the empty text for an empty list. It
// returns ErrInvalid for an unknown key or a value the key does not take,
// ErrManagedLocked for a key the managed policy sets, and an *out.Error when
// the file the change writes is not the content in force (see inForce).
func PlanChange(snap *Snapshot, key, text string) (SettingChange, error) {
	if key == "mode" {
		return planMode(snap, text)
	}
	k, ok := keyInfo(key)
	if !ok {
		// The key is what a caller typed: quoted and cut, so a message can
		// be printed as it is.
		return SettingChange{}, fmt.Errorf("%w: %.64q: unknown key", ErrInvalid, key)
	}
	v := Value{Text: text}
	if k.Kind == KindList {
		v = Value{Text: "", List: splitList(text)}
	}
	next, err := snap.settings.With(key, v)
	if err != nil {
		return SettingChange{}, err
	}
	if snap.settings.Locked(key) {
		return SettingChange{}, fmt.Errorf("%s: %w", key, ErrManagedLocked)
	}
	base, err := inForce(snap, SettingsFile)
	if err != nil {
		return SettingChange{}, err
	}
	old, _ := snap.settings.Get(key)
	nv, _ := next.Get(key)
	return SettingChange{
		Key: key, Old: old, New: nv, Same: old.equal(nv), Loosens: loosens(key, old, nv),
		File: SettingsFile, Base: base, settings: next,
	}, nil
}

func planMode(snap *Snapshot, text string) (SettingChange, error) {
	m, ok := ParseMode(text)
	if !ok {
		return SettingChange{}, fmt.Errorf("%w: mode: must be one of silent-allow, silent-deny, ask, block-all", ErrInvalid)
	}
	base, err := inForce(snap, RulesFile)
	if err != nil {
		return SettingChange{}, err
	}
	old := snap.local.Mode
	if old == "" {
		old = rules.ModeSilentAllow
	}
	if _, _, pending := snap.Rollback(); pending && old == rules.ModeBlockAll && m == rules.ModeBlockAll {
		// The second set of block-all within its wait is its confirmation:
		// person tier, as the first one was.
		return SettingChange{
			Key: "mode", Old: Value{Text: string(old)}, New: Value{Text: string(m)}, Loosens: true, Confirm: true,
			File: RulesFile, Base: base, rules: cloneSet(snap.local),
		}, nil
	}
	set := cloneSet(snap.local)
	set.Mode = m
	return SettingChange{
		Key: "mode", Old: Value{Text: string(old)}, New: Value{Text: string(m)}, Same: old == m,
		Loosens: ModeLoosens(old, m), File: RulesFile, Base: base, rules: set,
	}, nil
}

// inForce returns the base of a change to the file name: its hash, or
// BaseAbsent when there is no file. A change is planned against the content
// in force, so it is refused while the file on disk is not that content:
// a hand edit with parts held for `zoyya import`, which the write would
// erase, or a file that failed its checks, which the write would replace
// unseen.
func inForce(snap *Snapshot, name string) (string, error) {
	fs, _ := snap.File(name)
	switch {
	case len(fs.Held) > 0:
		hint := "apply them with `" + fs.Import + "`, or edit the file back, then set it again"
		return "", out.Errf(out.RuleChanged, hint,
			"%s holds %d hand-edited part(s) that wait for `sudo zoyya import`; a change now would erase them", name, len(fs.Held))
	case fs.From == FromFile:
	case fs.From == FromDefault && fs.Hash == "":
		return BaseAbsent, nil
	default:
		return "", out.Errf(out.ConfigInvalid, "fix the file (`zoyya doctor` names the fault), then set it again",
			"%s failed its checks and is not in force; a change now would replace it unseen", name)
	}
	return fs.Hash, nil
}

// splitList splits comma-separated names; the empty text is the empty list.
func splitList(text string) []string {
	list := []string{}
	if strings.TrimSpace(text) == "" {
		return list
	}
	for _, n := range strings.Split(text, ",") {
		list = append(list, strings.TrimSpace(n))
	}
	return list
}

// ApplyChange writes a planned change and puts it in force. The caller has
// checked the tier and written the audit row first. A change to the value in
// force writes nothing. The write is refused with RULE_CHANGED when the file
// moved since the change was planned.
func (s *Store) ApplyChange(ctx context.Context, ch SettingChange) (*Snapshot, error) {
	if ch.Same {
		return s.Current(), nil
	}
	if ch.Confirm {
		if err := s.ConfirmMode(ctx); err != nil {
			return nil, err
		}
		return s.Current(), nil
	}
	switch ch.File {
	case RulesFile:
		return s.WriteRules(ctx, ch.rules, ch.Base)
	case SettingsFile:
		return s.WriteSettings(ctx, ch.settings, ch.Base)
	}
	return nil, errors.New("a change that names no file")
}

// PlanRules plans the write of next as the local rules, with the mode next
// holds. It is planned against rules.toml as it is in snap, so the write is
// refused when the file moved since, and refused now (an *out.Error) while
// the file on disk is not the content in force. Same says next is the
// content in force: nothing is written. The caller judges the tier.
func PlanRules(snap *Snapshot, next rules.Set) (SettingChange, error) {
	base, err := inForce(snap, RulesFile)
	if err != nil {
		return SettingChange{}, err
	}
	next = cloneSet(next)
	for i := range next.Rules {
		next.Rules[i].Origin = rules.OriginLocal
	}
	old, oerr := rules.Marshal(snap.local)
	now, nerr := rules.Marshal(next)
	if nerr != nil {
		return SettingChange{}, out.Errf(out.RuleInvalid, "", "%v", nerr)
	}
	return SettingChange{
		Key: "rules", File: RulesFile, Base: base, Same: oerr == nil && string(old) == string(now), rules: next,
	}, nil
}
