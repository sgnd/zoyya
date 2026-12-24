package names

import (
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// Candidate is one name of a connection and whether zoyyad confirmed it.
type Candidate struct {
	sensor.Name
	Confirmed bool
}

// Outcome is the decision on a connection with its names.
type Outcome struct {
	rules.Decision
	// Host is the name to show for the connection, "" when it has none,
	// and Confirmed whether zoyyad confirmed it.
	Host      string
	Confirmed bool
	// NotConfirmed: an allow rule would have matched through a name zoyyad
	// has not confirmed, so the connection was decided by its address.
	// Waived names that rule.
	NotConfirmed bool
	Waived       rules.RuleRef
	// Lookups are the names an allow rule would match through once they
	// are confirmed: the names to look up.
	Lookups []string
}

// Decide decides connection c, whose Host is ignored, with its names.
// The engine runs once for each name. A result that holds back (deny or
// ask) counts as it is. A result that allows through a rule with a host
// counts only when its name is confirmed; otherwise it is replaced by the
// result with no name, by address only. The verdict is the strictest of
// the results, deny, then ask, then allow; when none matched, the mode
// decides. One exception keeps shared addresses usable: when the name the
// process asked for is confirmed, its result alone decides.
func Decide(m *rules.Matcher, q rules.Query, c rules.Connection, names []Candidate) Outcome {
	// The result by address reads no rule with a host; a name the caller
	// saw is matched in its own run below.
	c.Host, c.NoHost = "", true
	var (
		byAddr   rules.Decision
		haveAddr bool
	)
	addrOnly := func() rules.Decision {
		if !haveAddr {
			byAddr, haveAddr = m.Match(q, c), true
		}
		return byAddr
	}
	if len(names) == 0 {
		return Outcome{Decision: addrOnly()}
	}
	var (
		best    Outcome
		bestSet bool
	)
	for _, n := range names {
		nc := c
		nc.Host, nc.NoHost = n.Host, false
		d := m.Match(q, nc)
		o := Outcome{Decision: d, Host: n.Host, Confirmed: n.Confirmed}
		if allowsByHost(d) && !n.Confirmed {
			o = Outcome{Decision: addrOnly(), Host: n.Host, NotConfirmed: true,
				Waived: rules.RuleRef{Origin: d.Origin, Number: d.Number, Rule: d.Rule}}
			best.Lookups = append(best.Lookups, n.Host)
		}
		if n.Own && n.Confirmed {
			return o
		}
		if !bestSet || stricter(o.Decision, best.Decision) {
			lookups := best.Lookups
			best, bestSet = o, true
			best.Lookups = lookups
		}
	}
	return best
}

// allowsByHost tells whether d allows through a rule with a host.
func allowsByHost(d rules.Decision) bool {
	return d.Matched && d.Verdict == rules.ActionAllow && d.Rule.Host != ""
}

// strictness orders decisions: deny, then ask, then allow, then no match.
func strictness(d rules.Decision) int {
	if !d.Matched {
		return 0
	}
	switch d.Verdict {
	case rules.ActionDeny:
		return 3
	case rules.ActionAsk:
		return 2
	case rules.ActionAllow:
		return 1
	}
	return 0
}

func stricter(a, b rules.Decision) bool { return strictness(a) > strictness(b) }
