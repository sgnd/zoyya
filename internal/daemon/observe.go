package daemon

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// The bounds of the rows that wait for a lookup.
const (
	// maxPending is how many rows wait at once: as many packets as the
	// queue of a later step holds.
	maxPending = 4096
	// maxPendingPerProcess is how many rows of one process wait at once.
	maxPendingPerProcess = 64
)

// Observer is the sink of the sensor: it writes each connection the sensor
// sees into the log, with the host name DNS answers gave for its address.
// It never blocks the sensor: the log's queue drops and counts, and a name
// that needs a lookup makes its row wait in a table the lookups' results
// and deadlines settle (Run), not in the sensor's goroutine.
type Observer struct {
	Log *store.Store // nil: no log, and nothing is written
	// Rules returns the rules in force and the query to match them with.
	// nil: no rules, so no name is looked up.
	Rules func() (*rules.Matcher, rules.Query)
	// Policy returns what the mode in force and its switches ask of each
	// connection and of the sensor's fail state. nil: silent-allow, every
	// switch off, open.
	Policy func() Policy
	// Lookups confirm names. nil: no name is looked up, and each name is
	// shown as not confirmed.
	Lookups *names.Pool
	// Facts tell the locality of an address and the file servers the host
	// mounted. nil: neither is known.
	Facts Facts
	// Accounts names the login a subordinate user id counts as, for the
	// rules by account. nil: every user id is its own.
	Accounts *account.Table
	// Beat runs after each pass of Run, with the time of the pass: a result
	// of a lookup, a deadline, a row that began to wait, or an idle tick.
	// Run's goroutine is its only caller, so a Run that is stuck stops it,
	// whatever else of zoyyad still runs. nil: no beat.
	Beat func(now time.Time)
	// idle is the longest time between two passes; 0: IdleTick. Only tests
	// set it.
	idle time.Duration

	mu      sync.Mutex
	ctx     context.Context // Run's; nil while Run does not run, and then nothing is looked up
	pending []*pendingRow   // in the order they came, which is the order of their deadlines
	perProc map[sensor.ProcessKey]int
	wake    chan struct{} // a row began to wait
}

// Policy is what the mode in force asks: how a connection no rule
// decides goes, which switches let their destinations pass, and the fail
// state the sensor holds while zoyyad is gone.
type Policy struct {
	// Mode decides what no rule does: silent-deny and block-all hold it
	// back; block-all also what a rule allows.
	Mode rules.Mode
	// FailClosed: the fail action of the mode whose fail state holds (the
	// mode that comes back while block-all waits for its confirmation) is
	// closed.
	FailClosed bool
	// AllowDNS lets port 53 of the machine's resolvers pass (allow-dns);
	// AllowLocalhost, loopback (allow-localhost). Both rank before every
	// rule, in every mode, and are the fail allow list of a closed state.
	AllowDNS, AllowLocalhost bool
}

// policy is Policy's answer, or silent-allow without one.
func (o *Observer) policy() Policy {
	if o.Policy == nil {
		return Policy{Mode: rules.ModeSilentAllow}
	}
	p := o.Policy()
	if p.Mode == "" {
		p.Mode = rules.ModeSilentAllow
	}
	return p
}

// FailState is the fail state the sensor holds (sensor.FailPolicy).
func (o *Observer) FailState() sensor.FailState {
	if o.Policy == nil {
		return sensor.FailState{}
	}
	p := o.Policy()
	return sensor.FailState{Closed: p.FailClosed, AllowDNS: p.AllowDNS, AllowLocalhost: p.AllowLocalhost}
}

// pendingRow is a connection whose row waits for the lookups of names.
type pendingRow struct {
	ev       sensor.Event
	deadline time.Time
	waits    []string // the names whose lookup it waits for
	// confirmed are the names whose lookup confirmed the row's address: the
	// row shows them confirmed whatever the cache keeps by the time it is
	// written.
	confirmed []string
	done      bool // written
}

// IdleTick is the longest time between two passes of Observer.Run, so its
// beat comes at least this often while it runs.
const IdleTick = 500 * time.Millisecond

// unknownParents ends the list of parents of a row whose chain is not
// whole: processes the sensor does not know may stand above the last one.
const unknownParents = "unknown"

// Observe writes one connection: a connect, or a UDP send with an address.
// The program's hash is empty until the sensor has hashed its file. When
// an allow rule would match through a name zoyyad has not confirmed, the
// name is looked up and the row waits for the result, at most
// names.LookupTime; the row then shows the name as confirmed or not.
func (o *Observer) Observe(ev sensor.Event) {
	if o.Log == nil {
		return
	}
	now := time.Now()
	if ev.Seen.IsZero() {
		ev.Seen = now
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	out, waits := o.decide(ev, now, true, nil)
	if len(waits) == 0 || len(o.pending) >= maxPending || o.perProc[ev.Process] >= maxPendingPerProcess {
		o.write(ev, out)
		return
	}
	if o.perProc == nil {
		o.perProc = make(map[sensor.ProcessKey]int)
	}
	o.perProc[ev.Process]++
	o.pending = append(o.pending, &pendingRow{ev: ev, deadline: ev.Seen.Add(names.LookupTime), waits: waits})
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// decide decides ev with its names as they stand at now, the names in
// confirmed counted as confirmed, and when start is set, starts the
// lookups the decision asks for and returns the names whose lookups it
// waits for.
func (o *Observer) decide(ev sensor.Event, now time.Time, start bool, confirmed []string) (names.Outcome, []string) {
	cands := make([]names.Candidate, len(ev.Names))
	for i, n := range ev.Names {
		cands[i] = names.Candidate{Name: n, Confirmed: slices.Contains(confirmed, n.Host) ||
			o.Lookups != nil && o.Lookups.State(n.Host, ev.IP, now) == names.Confirmed}
	}
	var (
		m *rules.Matcher
		q rules.Query
	)
	if o.Rules != nil {
		m, q = o.Rules()
	}
	out := names.Decide(m, q, o.connection(ev), cands)
	if !start || o.Lookups == nil || o.ctx == nil {
		return out, nil
	}
	var waits []string
	for _, host := range out.Lookups {
		switch o.Lookups.Lookup(o.ctx, host, ev.IP, ev.Process, ttlOf(ev.Names, host), ev.Seen, now) {
		case names.Started, names.Joined:
			waits = append(waits, host)
		}
	}
	return out, waits
}

func ttlOf(ns []sensor.Name, host string) uint32 {
	var ttl uint32
	for _, n := range ns {
		if n.Host == host {
			ttl = max(ttl, n.TTL)
		}
	}
	return ttl
}

// Run settles the rows that wait for lookups, until ctx ends: a result
// writes the rows that waited only for it, and a row whose deadline passed
// is written with its names as they stand. At the end it writes every row
// that still waits, and waits for the lookups that run. Run never waits on
// a lookup: each sends its one result on a channel Run reads. Run is the
// decision loop: after each pass, and at least every IdleTick, it calls
// Beat.
func (o *Observer) Run(ctx context.Context) {
	o.mu.Lock()
	o.ctx = ctx
	o.wake = make(chan struct{}, 1)
	wake := o.wake
	o.mu.Unlock()
	var results <-chan names.Result
	if o.Lookups != nil {
		results = o.Lookups.Results()
		defer o.Lookups.Wait()
	}
	idle := o.idle
	if idle <= 0 {
		idle = IdleTick
	}
	o.beat(time.Now())
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			o.stop()
			return
		case res := <-results:
			o.settle(res, time.Now())
		case <-timer.C:
		case <-wake:
		}
		now := time.Now()
		next := o.expire(now)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		wait := idle
		if !next.IsZero() {
			wait = min(wait, next.Sub(now))
		}
		timer.Reset(wait)
		o.beat(now)
	}
}

// beat tells Beat of a pass at now.
func (o *Observer) beat(now time.Time) {
	if o.Beat != nil {
		o.Beat(now)
	}
}

// settle takes the result of a lookup, and writes each row that waited
// for it and for nothing else. A row whose address the lookup confirmed
// shows that name confirmed.
func (o *Observer) settle(res names.Result, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	confirmed := o.Lookups.Apply(res, now)
	for _, p := range o.pending {
		if p.done {
			continue
		}
		for i, h := range p.waits {
			if h == res.Name {
				p.waits = append(p.waits[:i:i], p.waits[i+1:]...)
				if slices.Contains(confirmed, p.ev.IP.Unmap()) {
					p.confirmed = append(p.confirmed, h)
				}
				break
			}
		}
		if len(p.waits) == 0 {
			o.finish(p, now)
		}
	}
}

// expire writes the rows whose deadline passed at now, drops the written
// ones from the head of the table, and returns the nearest deadline left,
// zero when no row waits.
func (o *Observer) expire(now time.Time) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, p := range o.pending {
		if !p.done && !p.deadline.After(now) {
			o.finish(p, now)
		}
	}
	i := 0
	for i < len(o.pending) && o.pending[i].done {
		i++
	}
	o.pending = o.pending[i:]
	for _, p := range o.pending {
		if !p.done {
			return p.deadline
		}
	}
	o.pending = nil
	return time.Time{}
}

// stop writes every row that still waits and ends the lookups' place in
// new rows.
func (o *Observer) stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for _, p := range o.pending {
		if !p.done {
			o.finish(p, now)
		}
	}
	o.pending, o.ctx = nil, nil
}

// finish writes the row of p with its names as they stand at now.
func (o *Observer) finish(p *pendingRow, now time.Time) {
	out, _ := o.decide(p.ev, now, false, p.confirmed)
	o.write(p.ev, out)
	p.done = true
	if o.perProc[p.ev.Process]--; o.perProc[p.ev.Process] <= 0 {
		delete(o.perProc, p.ev.Process)
	}
}

// write queues the row of ev, with the name out shows.
func (o *Observer) write(ev sensor.Event, out names.Outcome) {
	o.Log.Observe(o.rowOf(ev, out))
}

// rowOf is the row of ev: what decided it by the steps of the queue
// (judge), the name out shows, and the mode in force.
func (o *Observer) rowOf(ev sensor.Event, out names.Outcome) store.Connection {
	p := o.policy()
	allow, by := judge(p, ev, out, o.Facts)
	verdict := "deny"
	if allow {
		verdict = "allow"
	}
	if by == byRule {
		verdict = out.Verdict.String()
	}
	origin, number := "", 0
	if by == byRule {
		origin, number = out.Origin.String(), out.Number
	}
	var socket uint64 // only a UDP connect may be an address check
	if ev.Protocol == 17 && !ev.Send {
		socket = ev.Cookie
	}
	host, source := "", "unknown"
	if out.Host != "" {
		host, source = out.Host, "unconfirmed"
		if out.Confirmed {
			source = "dns"
		}
	}
	return store.Connection{
		SeenAt:     ev.Seen,
		Account:    strconv.FormatUint(uint64(ev.UID), 10),
		Program:    store.Program{Path: ev.Program.Display(ev.Comm), SHA256: ev.Program.Hash},
		Parents:    parents(ev),
		Direction:  "out",
		Host:       host,
		HostSource: source,
		IP:         ev.IP.Unmap().String(),
		Port:       ev.Port,
		Protocol:   protocolName(ev.Protocol),
		Verdict:    verdict,
		DecidedBy:  by,
		RuleOrigin: origin,
		RuleNumber: number,
		Mode:       string(p.Mode),
		Socket:     socket,
	}
}

// protocolName is the name of an IP protocol in the log, or its number.
func protocolName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.Itoa(int(p))
}

// parents are the texts of the parents of ev for its row, the nearest
// first, each shown as its program is: proven or marked unknown. A chain
// that is not whole ends in "unknown".
func parents(ev sensor.Event) []string {
	out := make([]string, 0, len(ev.Parents)+1)
	for _, p := range ev.Parents {
		out = append(out, p.Program.Display(p.Comm))
	}
	if !ev.ParentsKnown {
		out = append(out, unknownParents)
	}
	return out
}
