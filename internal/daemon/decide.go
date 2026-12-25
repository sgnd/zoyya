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

// Decide is the verdict on a flow the sensor holds (sensor.Decider), by
// judge: a switch that is on lets its destination pass; block-all holds
// back the rest; else the rule that would decide it, with its names as
// they stand now (names.Decide): a deny or an ask holds the flow back (ask
// is not built, so a flow nobody can be asked about is held back), an
// allow, a hide or a notify lets it pass; with no rule the mode decides:
// silent-deny holds it back, silent-allow lets it pass. It starts no
// lookup: a name an allow rule needs is confirmed by the lookup its
// connect's row started, and until then the flow is decided by its
// address. The observer's lock is held only to read the lookups' states,
// and waited for at most decideLockWait; the rules are matched outside it.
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
	if allow, _ := judge(o.policy(), ev, out, o.Facts); allow {
		return sensor.Accept
	}
	return sensor.Drop
}

// What decided a connection, as its row names it.
const (
	byList = "list" // a switch: allow-dns, allow-localhost
	byRule = "rule"
	byMode = "mode"
)

// judge is the one place that turns the rule outcome out of ev into a
// verdict under p, and says what decided it. The queue's verdict and the
// row follow it, so they cannot disagree.
func judge(p Policy, ev sensor.Event, out names.Outcome, f Facts) (allow bool, by string) {
	ip := ev.IP.WithZone("").Unmap()
	switch {
	case p.AllowLocalhost && ip.IsLoopback():
		return true, byList
	case p.AllowDNS && ev.Port == dnsPort && (ev.Protocol == rules.ProtocolUDP || ev.Protocol == rules.ProtocolTCP) &&
		f != nil && f.Resolver(ip):
		return true, byList
	case p.Mode == rules.ModeBlockAll:
		return false, byMode
	case out.Matched:
		return out.Verdict != rules.ActionDeny && out.Verdict != rules.ActionAsk, byRule
	}
	return p.Mode != rules.ModeSilentDeny, byMode
}

// dnsPort is the port allow-dns lets through to the machine's resolvers.
const dnsPort = 53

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
