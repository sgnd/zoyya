package config

import (
	"fmt"

	"github.com/sgnd/zoyya/internal/rules"
)

// modeStrictness orders the modes by how much they hold back. A file without
// a mode runs the install default, silent-allow. A mode not named here, one
// added to the rule engine later, ranks below every mode named: a change to
// it waits for the person until it is ranked.
func modeStrictness(m rules.Mode) int {
	switch m {
	case rules.ModeBlockAll:
		return 4
	case rules.ModeSilentDeny:
		return 3
	case rules.ModeAsk:
		return 2
	case rules.ModeSilentAllow, "":
		return 1
	}
	return 0
}

// StricterMode returns the stricter of two modes: block-all, then
// silent-deny, then ask, then silent-allow.
func StricterMode(a, b rules.Mode) rules.Mode {
	if modeStrictness(b) > modeStrictness(a) {
		return b
	}
	return a
}

// safeToAdd reports whether adding r can only hold back more. A deny never
// lets anything through; a rule that is off decides nothing; notify only
// marks. An allow or an ask can outrank a deny, and a hide hides traffic.
func safeToAdd(r rules.Rule) bool {
	return r.Off || r.Action == rules.ActionDeny || r.Action == rules.ActionNotify
}

// safeToRemove reports whether removing r can only hold back more: an allow
// that goes leaves the decision to rules that are at least as strict, a hide
// that goes shows more, a rule that is off decided nothing.
func safeToRemove(r rules.Rule) bool {
	return r.Off || r.Action == rules.ActionAllow || r.Action == rules.ActionHide
}

// ruleKey is the identity of a rule's content: its line in rules.toml.
func ruleKey(r rules.Rule) string {
	b, err := rules.Marshal(rules.Set{Rules: []rules.Rule{r}})
	if err != nil {
		// A rule of a valid set always writes. Keyed on its fields, an
		// unwritable rule still differs from every other rule.
		return fmt.Sprintf("%#v", r)
	}
	return string(b)
}

// splitEdit splits a hand edit of rules.toml from cur to next. It returns the
// set to apply now, which takes every part of next that tightens, and the
// parts held back because they loosen. A changed rule is the old rule removed
// and the new one added, each judged alone. When the parts cannot be put
// together into a valid set (two rules with one id, for example), nothing of
// the edit applies and the whole edit is held.
func splitEdit(cur, next rules.Set) (rules.Set, []string) {
	var held []string
	applied := rules.Set{Mode: next.Mode}
	if modeStrictness(next.Mode) < modeStrictness(cur.Mode) {
		applied.Mode = cur.Mode
		held = append(held, fmt.Sprintf("mode %s", modeName(next.Mode)))
	}

	have := map[string]int{}
	for _, r := range cur.Rules {
		have[ruleKey(r)]++
	}
	want := map[string]int{}
	for _, r := range next.Rules {
		want[ruleKey(r)]++
	}

	used := map[string]int{}
	for i, r := range next.Rules {
		k := ruleKey(r)
		used[k]++
		if used[k] <= have[k] || safeToAdd(r) {
			applied.Rules = append(applied.Rules, r)
			continue
		}
		held = append(held, fmt.Sprintf("rule %d (%s) added", i+1, describe(r)))
	}
	kept := map[string]int{}
	for i, r := range cur.Rules {
		k := ruleKey(r)
		kept[k]++
		if kept[k] <= want[k] || safeToRemove(r) {
			continue
		}
		applied.Rules = append(applied.Rules, r)
		held = append(held, fmt.Sprintf("rule %d (%s) removed or changed", i+1, describe(r)))
	}
	if err := applied.Validate(); err != nil {
		return cur, []string{"the whole edit: its parts that tighten do not make a valid file on their own: " + err.Error()}
	}
	return applied, held
}

func modeName(m rules.Mode) string {
	if m == "" {
		return string(rules.ModeSilentAllow) + " (no mode)"
	}
	return string(m)
}

func describe(r rules.Rule) string {
	what := r.Action.String()
	if r.ID != "" {
		what += " " + r.ID
	}
	if r.Off {
		what += ", off"
	}
	return what
}

// splitSettings does for config.toml what splitEdit does for rules.toml.
func splitSettings(cur, next Settings) (Settings, []string) {
	var held []string
	applied := Settings{vals: map[string]Value{}}
	for _, k := range keys {
		ov, _ := cur.Get(k.Name)
		nv, _ := next.Get(k.Name)
		switch {
		case loosens(k.Name, ov, nv):
			held = append(held, fmt.Sprintf("%s %s", k.Name, nv.Text))
			if cur.IsSet(k.Name) {
				applied.vals[k.Name] = ov
			}
		case next.IsSet(k.Name):
			applied.vals[k.Name] = nv
		}
	}
	return applied, held
}
