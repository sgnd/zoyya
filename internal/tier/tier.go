// Package tier is the tier table of zoyya: what an agent may do with each
// command, keyed by (noun, verb) or (noun, area, verb), the cases in which a
// command needs more than its base tier, the rows only a person runs, and
// which commands need admin rights.
//
// It holds data and the questions asked of it. It imports no command-line
// code and no platform code, so the command line and the daemon share one
// table.
package tier

import (
	"cmp"
	"slices"
)

// Tier says what an agent may do with a command. The tiers are ordered from
// the loosest to the strictest.
type Tier int

const (
	TierRead      Tier = iota + 1 // looks only
	TierChange                    // reversible, or only zoyya's own list, and it tightens
	TierProtected                 // a change to a rule or profile marked --protected
	TierDangerous                 // cannot be undone
	TierSafety                    // turns off one of zoyya's own checks
	TierPerson                    // no flag opens it: a person runs it
)

func (t Tier) String() string {
	switch t {
	case TierRead:
		return "read"
	case TierChange:
		return "change"
	case TierProtected:
		return "protected"
	case TierDangerous:
		return "dangerous"
	case TierSafety:
		return "safety"
	case TierPerson:
		return "person"
	}
	return "unknown"
}

// Confirm is a case in which a command needs more than its base tier: the
// stricter tier, the flag a person's yes takes (none for a person row: no
// flag opens it) and the case in plain words.
type Confirm struct {
	Tier Tier
	Flag string
	When string
}

// TierOf returns the base tier of a key. ok is false when the key has no row.
func TierOf(k Key) (Tier, bool) {
	t, ok := tierTable[k]
	return t, ok
}

// ConfirmsOf returns the cases in which the command needs more than its base
// tier, loosest first.
func ConfirmsOf(k Key) []Confirm { return confirmRows[k] }

// AdminOf says whether the command needs admin rights. Reading needs none;
// every change does, apart from the commands in noAdmin.
func AdminOf(k Key) bool {
	t, ok := TierOf(k)
	if !ok || t == TierRead {
		return false
	}
	for _, e := range noAdmin {
		if e == k {
			return false
		}
	}
	return true
}

// HasPersonRow reports whether a command is person-only for an agent: its
// base tier is person, or one of its cases is.
func HasPersonRow(k Key) bool {
	if t, _ := TierOf(k); t == TierPerson {
		return true
	}
	for _, c := range ConfirmsOf(k) {
		if c.Tier == TierPerson {
			return true
		}
	}
	return false
}

// Keys returns every key that has a tier row, in the order of noun, area
// and verb.
func Keys() []Key {
	ks := make([]Key, 0, len(tierTable))
	for k := range tierTable {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b Key) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Area, b.Area), cmp.Compare(a.Verb, b.Verb))
	})
	return ks
}

// RuleFields returns the fields of a rule, each a flag of rule create and
// rule edit. They live here because the person row of rule edit is built
// from them.
func RuleFields() []string { return slices.Clone(ruleFields) }

// RuleEditFlags returns the flags of rule edit: every field, and --off.
func RuleEditFlags() []string { return slices.Clone(ruleEditFlags) }
