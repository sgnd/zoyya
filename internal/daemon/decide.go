package daemon

import (
	"time"

	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// decideLockWait bounds how long Decide waits for the observer's lock,
// which it needs only to read which names the lookups confirmed. Past it,
// every name counts as not confirmed, which only tightens.
const decideLockWait = 20 * time.Millisecond

// Decide is the verdict on a flow the sensor holds (sensor.Decider): the
// rule that would decide it, with its names as they stand now, by the same
// steps as the row of its connect (names.Decide). A deny holds the flow
// back. So does an ask: ask is not built, and a flow nobody can be asked
// about is held back rather than let through. An allow, a hide or a notify
// lets it pass, and with no rule the mode in force decides, which lets it
// pass (the modes that hold back are not built). It starts no lookup: a
// name an allow rule needs is confirmed by the lookup its connect's row
// started, and until then the flow is decided by its address. The
// observer's lock is held only to read the lookups' states, and waited for
// at most decideLockWait; the rules are matched outside it.
func (o *Observer) Decide(ev sensor.Event) sensor.Verdict {
	now := time.Now()
	cands := make([]names.Candidate, len(ev.Names))
	for i, n := range ev.Names {
		cands[i] = names.Candidate{Name: n}
	}
	if o.Lookups != nil && len(cands) > 0 && o.lockWithin(decideLockWait) {
		for i, n := range ev.Names {
			cands[i].Confirmed = o.Lookups.State(n.Host, ev.IP, now) == names.Confirmed
		}
		o.mu.Unlock()
	}
	var (
		m *rules.Matcher
		q rules.Query
	)
	if o.Rules != nil {
		m, q = o.Rules()
	}
	out := names.Decide(m, q, build(ev, o.Facts), cands)
	if out.Matched && (out.Verdict == rules.ActionDeny || out.Verdict == rules.ActionAsk) {
		return sensor.Drop
	}
	return sensor.Accept
}

// lockWithin takes the observer's lock, waiting at most d.
func (o *Observer) lockWithin(d time.Duration) bool {
	end := time.Now().Add(d)
	for !o.mu.TryLock() {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}
