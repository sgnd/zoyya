//go:build linux || darwin

package daemon

import (
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

// A glob is a pattern as a regular expression is; a plain host is not.
func TestHostPatternIsAGlobOrARegularExpression(t *testing.T) {
	for m, want := range map[rules.HostMatch]bool{rules.MatchGlob: true, rules.MatchRegex: true, rules.MatchExact: false, rules.MatchDomain: false} {
		if got := hostPattern(rules.Rule{Host: "a.example", Match: m}); got != want {
			t.Errorf("match %d: %v, want %v", m, got, want)
		}
	}
}

// The counts of a removal take an ask as a deny, and an edit says that the
// rule it changes is off.
func TestTheConfirmTextCountsAsksAndNamesARuleThatIsOff(t *testing.T) {
	ask := rules.RuleRef{Number: 1, Rule: rules.Rule{Host: "a.example", Action: rules.ActionAsk}}
	if text := removeText([]rules.RuleRef{ask}); !strings.HasPrefix(text, "remove 1 rule(s), 1 of them deny or ask, 0 protected: ") {
		t.Errorf("remove: %q", text)
	}
	off := ask
	off.Rule.Off = true
	if text, _ := editText(off, off.Rule, []rules.Field{{Name: "port", Value: "443"}}); !strings.Contains(text, "switched off): --port 443") {
		t.Errorf("edit: %q", text)
	}
}

// A removal nobody is asked about has no bound on its text.
func TestABatchNobodyIsAskedAboutIsNotBounded(t *testing.T) {
	refs, long := make([]rules.RuleRef, 2), strings.Repeat("x", presence.MaxText+1)
	if oe := batchFits(tier.TierChange, refs, long); oe != nil {
		t.Errorf("change tier: %v", oe)
	}
	if oe := batchFits(tier.TierPerson, refs, long); oe == nil {
		t.Error("person tier: a text that is cut passed")
	}
}

// In a held edit that replaces a pattern the one that comes is shown whole
// and the one that goes gives way; several long rules are refused, not
// shortened.
func TestAHeldEditKeepsThePatternThatComesWhole(t *testing.T) {
	ref := func(host string) rules.RuleRef {
		return rules.RuleRef{Number: 1, Rule: rules.Rule{Host: host, Match: rules.MatchRegex, Action: rules.ActionAllow}}
	}
	text, oe := heldText(config.HeldPlan{Added: []rules.RuleRef{ref(widePattern)}, Removed: []rules.RuleRef{ref("w" + strings.Repeat("y", 240) + "z")}}, nil)
	if oe != nil || !strings.Contains(text, "--host "+widePattern) || !strings.Contains(text, " more bytes …") {
		t.Errorf("text %q, %v", text, oe)
	}
	long := rules.RuleRef{Number: 1, Rule: rules.Rule{Program: longPath, Action: rules.ActionAllow}}
	three := []rules.RuleRef{long, long, long}
	if text, oe := heldText(config.HeldPlan{Added: three}, nil); oe == nil {
		t.Errorf("three added: %q", text)
	}
	if text, oe := heldText(config.HeldPlan{Removed: three}, nil); oe == nil {
		t.Errorf("three taken out: %q", text)
	}
}

// Quotes can make a value longer than its room while its own length fits:
// it stays whole.
func TestShownFlagsKeepsAQuotedValueThatFits(t *testing.T) {
	v := strings.Repeat("'\"", 30)
	want := "--program \"" + strings.Repeat("'\\\"", 30) + "\""
	if got := shownFlags([]rules.Field{{Name: "program", Value: v}}, cut{30, 0}); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
