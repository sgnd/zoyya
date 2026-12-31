package daemon

import (
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

// The texts a person confirms. The person check cuts a text longer than
// presence.MaxText, so what matters most comes first, a note, which decides
// nothing and may be long, is never printed, and a rule command whose text
// does not fit is refused (textFits).

// confirmFirst are the fields that lead the text of a rule command, and
// confirmLast the ones that change nothing a rule matches or does.
var (
	confirmFirst = []string{"action", "off"}
	confirmLast  = []string{"protected", "note"}
)

// confirmFields orders fields for the text a person confirms: the action
// first, then what the rule matches, the protection last. noted says that a
// note was left out.
func confirmFields(fields []rules.Field) (ordered []rules.Field, noted bool) {
	place := func(f rules.Field) int {
		if i := slices.Index(confirmFirst, f.Name); i >= 0 {
			return i - len(confirmFirst)
		}
		return 1 + slices.Index(confirmLast, f.Name) // 0: in neither
	}
	for _, f := range fields {
		if f.Name == "note" {
			noted = true
			continue
		}
		ordered = append(ordered, f)
	}
	slices.SortStableFunc(ordered, func(a, b rules.Field) int { return place(a) - place(b) })
	return ordered, noted
}

// createText is what a person confirms for `rule create`.
func createText(number int, fields []rules.Field) string {
	shown, noted := confirmFields(fields)
	text := "create rule " + strconv.Itoa(number) + ": " + flagText(shown)
	if noted {
		text += ", its note not shown"
	}
	return text
}

// editText is what a person confirms for `rule edit`: the fields it sets.
func editText(number int, changed []rules.Field) string {
	shown, noted := confirmFields(changed)
	text := "edit rule " + strconv.Itoa(number) + ": " + flagText(shown)
	switch {
	case noted && len(shown) == 0:
		text += "note changed"
	case noted:
		text += ", note changed"
	}
	return text
}

// removeText is what a person confirms for `rule remove`: how many rules go
// and how many of them hold back or are protected, then each of them.
func removeText(refs []rules.RuleRef) string {
	held, protected := 0, 0
	named := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref.Rule.Action == rules.ActionDeny || ref.Rule.Action == rules.ActionAsk {
			held++
		}
		if ref.Rule.Protected {
			protected++
		}
		named = append(named, shownRule(ref))
	}
	return "remove " + strconv.Itoa(len(refs)) + " rule(s), " + strconv.Itoa(held) + " of them deny or ask, " +
		strconv.Itoa(protected) + " protected: " + strings.Join(named, ", ")
}

// shownRule is a whole rule as the person check shows it: every field but
// the note, which decides nothing.
func shownRule(ref rules.RuleRef) string {
	r := ref.Rule
	note := ""
	if r.Note != "" {
		r.Note, note = "", ", its note not shown"
	}
	return "rule " + strconv.Itoa(ref.Number) + " (" + flagText(rules.FieldValues(r)) + offText(r) + note + ")"
}

// textFits refuses a rule command of tier t whose text the person check
// would cut: a person confirms only what they can read whole. A change no
// person is asked about has no such bound.
func textFits(t tier.Tier, text, hint string) *out.Error {
	if t <= tier.TierChange || len(text) <= presence.MaxText {
		return nil
	}
	return out.Errf(out.CodeUsage, hint,
		"the change does not fit in what the person check shows (%d bytes, at most %d), so a person could not read all of it; nothing was changed",
		len(text), presence.MaxText)
}
