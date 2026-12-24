package names

import (
	"maps"
	"sync/atomic"
	"time"
)

// RelayTail is how long a relay's mark lasts after its last loss. A
// resolver fetches names for every account that resolves through it, so
// its mark makes every borrowed name unknown: it holds while losses go on,
// and a little after, never MaxLife.
const RelayTail = 5 * time.Minute

// MaxMarked is how many accounts the loss marks hold. An account that finds
// them full counts as one of the "other accounts" (Losses.LoseOthers).
const MaxMarked = 8192

// Why is the reason an account may lack names.
type Why uint8

// The reasons, in the order doctor lists them.
const (
	// WhyOver: the kernel dropped a DNS record past the account's budget.
	WhyOver Why = iota
	// WhyFull: the DNS ring had no room for a record of the account.
	WhyFull
	// WhyQueries: the tracker turned a query of the account away.
	WhyQueries
	// WhyUnread: a count of losses could not be read, and the account had
	// DNS traffic then.
	WhyUnread
	// WhyRelay: a local resolver's account lost records (any of the reasons
	// above); its mark is short (RelayTail).
	WhyRelay
	// NumWhy is the number of reasons.
	NumWhy
)

// Text is how doctor names the reason.
func (w Why) Text() string {
	switch w {
	case WhyOver:
		return "past the account's DNS budget"
	case WhyFull:
		return "the DNS ring was full"
	case WhyQueries:
		return "too many DNS queries waiting"
	case WhyRelay:
		return "resolver over budget"
	}
	return "a count of lost DNS records could not be read"
}

type mark struct {
	until time.Time
	why   Why
}

// Losses are the accounts whose DNS answers may have been lost: each may
// lack names until MaxLife after its last loss. A loss of an account the
// kernel had no room for marks every account that is not among the known
// ones (LoseOthers). The methods other than Counts are for one goroutine.
type Losses struct {
	marked map[uint32]mark
	// others marks every account not in known: the accounts that share the
	// kernel's one slot of accounts past its map.
	others    mark
	known     map[uint32]bool
	counts    atomic.Pointer[[NumWhy]int] // live marks by why, as of the last change
	othersSet atomic.Bool
	// relays are the accounts whose marks last RelayTail and count as
	// WhyRelay.
	relays map[uint32]bool
}

// SetRelays names the accounts of local resolvers.
func (l *Losses) SetRelays(uids []uint32) {
	l.relays = make(map[uint32]bool, len(uids))
	for _, u := range uids {
		l.relays[u] = true
	}
}

// NewLosses makes empty losses.
func NewLosses() *Losses {
	l := &Losses{marked: make(map[uint32]mark), known: make(map[uint32]bool)}
	l.count(time.Time{})
	return l
}

// Lose marks uid as perhaps lacking names, from now, for why.
func (l *Losses) Lose(uid uint32, why Why, now time.Time) {
	life := MaxLife
	if l.relays[uid] {
		why, life = WhyRelay, RelayTail
	}
	if _, ok := l.marked[uid]; !ok && len(l.marked) >= MaxMarked {
		l.prune(now)
		if len(l.marked) >= MaxMarked {
			l.others = mark{now.Add(life), why}
			delete(l.known, uid)
			l.count(now)
			return
		}
	}
	l.marked[uid] = mark{now.Add(life), why}
	l.count(now)
}

// LoseOthers marks, from now, every account that is not in known: the
// accounts the kernel kept in its one shared slot. known is copied.
func (l *Losses) LoseOthers(known map[uint32]bool, why Why, now time.Time) {
	l.known = maps.Clone(known)
	l.others = mark{now.Add(MaxLife), why}
	l.count(now)
}

// Lost tells whether uid may lack names at now.
func (l *Losses) Lost(uid uint32, now time.Time) bool {
	if m, ok := l.marked[uid]; ok {
		if m.until.After(now) {
			return true
		}
		delete(l.marked, uid)
	}
	return l.others.until.After(now) && !l.known[uid]
}

// Prune drops the marks that ended by now.
func (l *Losses) Prune(now time.Time) {
	l.prune(now)
	l.count(now)
}

func (l *Losses) prune(now time.Time) {
	for uid, m := range l.marked {
		if !m.until.After(now) {
			delete(l.marked, uid)
		}
	}
}

func (l *Losses) count(now time.Time) {
	var c [NumWhy]int
	for _, m := range l.marked {
		if m.until.After(now) {
			c[m.why]++
		}
	}
	l.counts.Store(&c)
	l.othersSet.Store(l.others.until.After(now))
}

// Counts are the accounts that may lack names, by why, and whether the
// other accounts may too. It may be called from any goroutine.
func (l *Losses) Counts() (byWhy [NumWhy]int, others bool) {
	return *l.counts.Load(), l.othersSet.Load()
}
