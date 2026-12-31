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
// decides nothing and may be long, is never printed. When the text of one
// rule does not fit, its long values are shortened with a mark that says how
// much is left out (shorten); only a host pattern that has to stay whole can
// stop such a change (patternFits), and never a removal. A batch that does
// not fit is refused, since it can be made smaller (batchFits).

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

// cut is how many bytes a long value keeps at each end: the host, and every
// other value. all keeps a value whole.
type cut struct{ rest, host int }

const all = -1

// whole is the cut of a text in which no value is shortened.
var whole = cut{all, all}

// cuts are tried in this order until the text fits: the host is shortened
// last. With 0 a long value shows only its length, so the text of one rule
// fits: no other field is long.
var cuts = []cut{whole, {120, all}, {80, all}, {50, all}, {30, all}, {20, all}, {12, all}, {6, all}, {0, all},
	{0, 120}, {0, 80}, {0, 50}, {0, 30}, {0, 20}, {0, 12}, {0, 6}, {0, 0}}

// shortEnough is the length up to which a value is never shortened: the mark
// would save nothing.
const shortEnough = 24

// shorten makes the text of one rule fit: build writes it with its long
// values cut. With pattern set the host stays whole, since the middle of a
// pattern can decide what it matches, and fits is false when the text is too
// long all the same.
func shorten(pattern bool, build func(c cut) string) (text string, fits bool) {
	for _, c := range cuts {
		if pattern && c.host != all {
			break
		}
		if text = build(c); len(text) <= presence.MaxText {
			return text, true
		}
	}
	return text, false
}

// hostPattern reports whether the host of r is a glob or a regular
// expression.
func hostPattern(r rules.Rule) bool {
	return r.Host != "" && (r.Match == rules.MatchGlob || r.Match == rules.MatchRegex)
}

// patternFits refuses a change at tier t whose host pattern does not fit
// whole. A change no person is asked about has no such bound.
func patternFits(t tier.Tier, fits bool) *out.Error {
	if fits || t <= tier.TierChange {
		return nil
	}
	return out.Errf(out.CodeUsage, "shorten the pattern, or split it over two rules",
		"the host pattern does not fit whole in what the person check shows, so a person could not read what it matches; nothing was changed")
}

// quoteShown quotes a value whole, in the shorter of a shell's single quotes
// and double quotes.
func quoteShown(v string) string {
	single, double := shellQuote(v), strconv.Quote(v)
	if len(double) < len(single) && single != v {
		return double
	}
	return single
}

// shownFlags is flagText with each long value shortened: both ends, since a
// path and a host say most at their end, and the number of bytes between
// them. The mark stands outside the quotes, so no value can imitate it.
func shownFlags(fields []rules.Field, c cut) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		keep := c.rest
		if f.Name == "host" {
			keep = c.host
		}
		v, quoted := f.Value, quoteShown(f.Value)
		// Quotes can make a short value long: it stays whole until only
		// lengths are left.
		if keep == all || len(quoted) <= 2*keep+shortEnough || (keep > 0 && len(v) <= 2*keep) {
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

// createText is what a person confirms for `rule create`. fits is false when
// its host pattern does not fit whole.
func createText(ref rules.RuleRef) (text string, fits bool) {
	shown, noted := confirmFields(rules.FieldValues(ref.Rule))
	return shorten(hostPattern(ref.Rule), func(c cut) string {
		text := "create rule " + strconv.Itoa(ref.Number) + ": " + shownFlags(shown, c)
		if noted {
			text += ", its note not shown"
		}
		return text
	})
}

// editText is what a person confirms for `rule edit`: the rule as it is, by
// its id, its action and where it applies, then the fields the edit sets.
// next is the rule after the edit. A host pattern in force after it, or one
// that how it is read changes, stays whole; one the edit replaces only names
// the rule, and may be shortened. fits is false when the pattern does not fit.
func editText(ref rules.RuleRef, next rules.Rule, changed []rules.Field) (text string, fits bool) {
	var now []rules.Field
	for _, f := range rules.FieldValues(ref.Rule) {
		if slices.Contains([]string{"action", "program", "group", "host", "match", "ip", "net"}, f.Name) {
			now = append(now, f)
		}
	}
	now, _ = confirmFields(now)
	shown, noted := confirmFields(changed)
	replaced := slices.ContainsFunc(changed, func(f rules.Field) bool { return f.Name == "host" })
	return shorten(hostPattern(next) || (!replaced && hostPattern(ref.Rule)), func(c cut) string {
		was := c
		if replaced {
			was.host = c.rest
		}
		text := "edit rule " + strconv.Itoa(ref.Number) + shownID(ref.Rule, c) + " (" + shownFlags(now, was) + offText(ref.Rule) + "): " +
			shownFlags(shown, c)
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
	build := func(c cut) string {
		named := make([]string, 0, len(refs))
		for _, ref := range refs {
			named = append(named, shownRule(ref, c, true))
		}
		return "remove " + strconv.Itoa(len(refs)) + " rule(s), " + strconv.Itoa(held) + " of them deny or ask, " +
			strconv.Itoa(protected) + " protected: " + strings.Join(named, ", ")
	}
	if len(refs) == 1 {
		text, _ := shorten(false, build) // always fits: every value may be shortened
		return text
	}
	return build(whole)
}

// shownRule is a rule as the person check shows it: every field but the
// note, the action first. With its values shortened, a rule that is there
// already (known) is named by its id too, so the person can look it up.
func shownRule(ref rules.RuleRef, c cut, known bool) string {
	fields, noted := confirmFields(rules.FieldValues(ref.Rule))
	text := "rule " + strconv.Itoa(ref.Number)
	if known && c != whole {
		text += shownID(ref.Rule, c)
	}
	text += " (" + shownFlags(fields, c) + offText(ref.Rule)
	if noted {
		text += ", its note not shown"
	}
	return text + ")"
}

// shownID is the id of r after a space, "" for a rule without one. An id is
// letters, digits, "-", "_" and "."; a long one is cut last, when only the
// lengths of long values are left.
func shownID(r rules.Rule, c cut) string {
	switch {
	case r.ID == "":
		return ""
	case c.rest == 0 && len(r.ID) > shortEnough:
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
