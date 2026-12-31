package daemon

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

// The texts a person confirms. The person check cuts a text longer than
// presence.MaxText, so what matters most comes first, and a note, which
// decides nothing and may be long, is never printed. A change of one rule can
// always be confirmed: when its text does not fit, its long values are
// shortened with a mark that says how much is left out (shorten). A batch
// that does not fit is refused, since it can be made smaller (batchFits).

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

// whole is the keep of a text in which no value is shortened.
const whole = -1

// keeps are how many bytes a shortened value keeps at each end, tried in
// this order until the text fits. With 0 a long value shows only its length,
// so the text of one rule always fits: no other field is long.
var keeps = []int{whole, 120, 80, 50, 30, 20, 12, 6, 0}

// shortEnough is the length up to which a value is never shortened: the mark
// would save nothing.
const shortEnough = 24

// shorten makes the text of one rule fit: build writes it with the long
// values cut to keep bytes at each end.
func shorten(build func(keep int) string) string {
	var text string
	for _, keep := range keeps {
		if text = build(keep); len(text) <= presence.MaxText {
			break
		}
	}
	return text
}

// shownFlags is flagText with each long value shortened: both ends, since a
// path and a host say most at their end, and the number of bytes between
// them. The mark stands outside the quotes, so no value can imitate it.
func shownFlags(fields []rules.Field, keep int) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		v, quoted := f.Value, shellQuote(f.Value)
		// Quotes can make a short value long: it stays whole until only
		// lengths are left.
		if keep == whole || len(quoted) <= 2*keep+shortEnough || (keep > 0 && len(v) <= 2*keep) {
			parts = append(parts, "--"+f.Name+" "+quoted)
			continue
		}
		if keep == 0 {
			parts = append(parts, "--"+f.Name+" … "+strconv.Itoa(len(v))+" bytes")
			continue
		}
		head, tail := keep, len(v)-keep
		for !utf8.RuneStart(v[head]) {
			head--
		}
		for !utf8.RuneStart(v[tail]) {
			tail++
		}
		parts = append(parts, "--"+f.Name+" "+strconv.Quote(v[:head])+"… "+strconv.Itoa(tail-head)+" more bytes …"+strconv.Quote(v[tail:]))
	}
	return strings.Join(parts, " ")
}

// createText is what a person confirms for `rule create`.
func createText(number int, fields []rules.Field) string {
	shown, noted := confirmFields(fields)
	return shorten(func(keep int) string {
		text := "create rule " + strconv.Itoa(number) + ": " + shownFlags(shown, keep)
		if noted {
			text += ", its note not shown"
		}
		return text
	})
}

// editText is what a person confirms for `rule edit`: the rule as it is, by
// its id, its action and where it applies, then the fields the edit sets.
func editText(ref rules.RuleRef, changed []rules.Field) string {
	var now []rules.Field
	for _, f := range rules.FieldValues(ref.Rule) {
		if slices.Contains([]string{"action", "program", "group", "host", "ip", "net"}, f.Name) {
			now = append(now, f)
		}
	}
	now, _ = confirmFields(now)
	shown, noted := confirmFields(changed)
	return shorten(func(keep int) string {
		text := "edit rule " + strconv.Itoa(ref.Number) + shownID(ref.Rule, keep) + " (" + shownFlags(now, keep) + offText(ref.Rule) + "): " +
			shownFlags(shown, keep)
		switch {
		case noted && len(shown) == 0:
			text += "note changed"
		case noted:
			text += ", note changed"
		}
		return text
	})
}

// removeText is what a person confirms for `rule remove`: how many rules go
// and how many of them hold back or are protected, then each of them.
func removeText(refs []rules.RuleRef) string {
	held, protected := 0, 0
	for _, ref := range refs {
		if ref.Rule.Action == rules.ActionDeny || ref.Rule.Action == rules.ActionAsk {
			held++
		}
		if ref.Rule.Protected {
			protected++
		}
	}
	build := func(keep int) string {
		named := make([]string, 0, len(refs))
		for _, ref := range refs {
			named = append(named, shownRule(ref, keep, true))
		}
		return "remove " + strconv.Itoa(len(refs)) + " rule(s), " + strconv.Itoa(held) + " of them deny or ask, " +
			strconv.Itoa(protected) + " protected: " + strings.Join(named, ", ")
	}
	if len(refs) == 1 {
		return shorten(build)
	}
	return build(whole)
}

// shownRule is a rule as the person check shows it: every field but the
// note, the action first. With its values shortened, a rule that is there
// already (known) is named by its id too, so the person can look it up.
func shownRule(ref rules.RuleRef, keep int, known bool) string {
	fields, noted := confirmFields(rules.FieldValues(ref.Rule))
	text := "rule " + strconv.Itoa(ref.Number)
	if known && keep != whole {
		text += shownID(ref.Rule, keep)
	}
	text += " (" + shownFlags(fields, keep) + offText(ref.Rule)
	if noted {
		text += ", its note not shown"
	}
	return text + ")"
}

// shownID is the id of r after a space, "" for a rule without one. An id is
// letters, digits, "-", "_" and "."; a long one is cut last, when only the
// lengths of long values are left.
func shownID(r rules.Rule, keep int) string {
	switch {
	case r.ID == "":
		return ""
	case keep == 0 && len(r.ID) > shortEnough:
		return " " + r.ID[:shortEnough] + "…"
	}
	return " " + r.ID
}

// batchFits refuses a removal of several rules at tier t whose text the
// person check would cut: a person confirms only what they can read whole. A
// change no person is asked about has no such bound.
func batchFits(t tier.Tier, refs []rules.RuleRef, text string) *out.Error {
	if t <= tier.TierChange || len(refs) == 1 || len(text) <= presence.MaxText {
		return nil
	}
	return out.Errf(out.CodeUsage, "remove the rules in smaller batches",
		"the change does not fit in what the person check shows (%d bytes, at most %d), so a person could not read all of it; nothing was changed",
		len(text), presence.MaxText)
}
