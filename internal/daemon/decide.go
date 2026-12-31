package daemon

import (
	"strconv"
	"time"

	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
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
func (o *Observer) Decide(ev sensor.Event) sensor.Decision {
	out := o.outcome(ev)
	allow, by := judge(o.policy(), ev, out, o.Facts)
	d := sensor.Decision{Verdict: sensor.Drop, By: by}
	if allow {
		d.Verdict = sensor.Accept
	}
	if by == byRule {
		d.RuleVerdict, d.RuleOrigin, d.RuleNumber = out.Verdict.String(), out.Origin.String(), out.Number
	}
	return d
}

// outcome is the rule outcome of ev with its names as the lookups stand
// now, read under the observer's lock, waited for at most decideLockWait
// (Decide).
func (o *Observer) outcome(ev sensor.Event) names.Outcome {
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
	return names.Decide(m, q, o.connection(ev), cands)
}

// connection is ev as the rule engine decides on it (build), with the login
// its user id counts as.
func (o *Observer) connection(ev sensor.Event) rules.Connection {
	c := build(ev, o.Facts)
	if c.UIDKnown && o.Accounts != nil {
		login, known := o.Accounts.Login(c.UID, time.Now())
		c.Login, c.LoginUnknown = login, !known
	}
	return c
}

// Dropped logs a flow the queue dropped (sensor.DropLogger), so the log
// shows the verdict the flow got and not only the one its connect's row
// showed. ev is the event the verdict was made on: the program only when
// the queue proved it. Each drop gets its own row: by the decider, a deny
// (or the ask of an ask rule) named as d decided it, the rule as it stood
// then; by the fail action, a deny decided by fail. It never waits: the
// log's queue drops and counts rather than block.
func (o *Observer) Dropped(ev sensor.Event, d sensor.Decision, cause sensor.DropCause) {
	if o.Log == nil {
		return
	}
	if ev.Seen.IsZero() {
		ev.Seen = time.Now()
	}
	row := o.rowOf(ev, names.Outcome{})
	row.Verdict, row.DecidedBy, row.RuleOrigin, row.RuleNumber = "deny", byFail, "", 0
	if cause == sensor.DropDecided && d.By != "" && d.By != byList {
		row.DecidedBy = d.By
		if d.By == byRule {
			row.RuleOrigin, row.RuleNumber = d.RuleOrigin, d.RuleNumber
			if d.RuleVerdict == "ask" {
				row.Verdict = "ask"
			}
		}
	}
	o.Log.Observe(row)
}

// The program texts of a summary of flows dropped at once: never joined,
// or summed per account past their process's drops, so no one program is
// named; the cause stands where a known cause of an unknown program does.
const (
	droppedOverShare   = "unknown, dropped over its queue share"
	droppedQueueFull   = "unknown, dropped with the queue full"
	droppedOverProcess = "a process of this account, dropped past its drops in the window"
)

// DroppedMany logs one summary of the flows of one account the queue
// dropped as they came (sensor.DropLogger): one deny row decided by fail,
// counting them from the first to the last, with no destination. A drop
// with no account has an empty account, which only the log's admin reads.
func (o *Observer) DroppedMany(s sensor.DropSummary) {
	if o.Log == nil || s.Count == 0 {
		return
	}
	path := droppedQueueFull
	switch s.Cause {
	case sensor.DropOverShare:
		path = droppedOverShare
	case sensor.DropOverProcess:
		path = droppedOverProcess
	}
	account := ""
	if s.UIDKnown {
		account = strconv.FormatUint(uint64(s.UID), 10)
	}
	o.Log.Observe(store.Connection{
		SeenAt: s.First, LastSeenAt: s.Last, Count: s.Count,
		Account: account, Program: store.Program{Path: path}, Parents: []string{unknownParents},
		Direction: "out", HostSource: "unknown", Verdict: "deny", DecidedBy: byFail,
		Mode: string(o.policy().Mode),
	})
}

// What decided a connection, as its row names it.
const (
	byList = "list" // a switch: allow-dns, allow-localhost
	byRule = "rule"
	byMode = "mode"
	byFail = "fail" // the fail action of the mode: nothing decided in time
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
