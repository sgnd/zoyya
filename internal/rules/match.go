package rules

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Matcher decides connections against one or two sets of rules, a managed set
// above the person's own. It holds no state that a match changes, so any
// number of goroutines may call Match.
type Matcher struct {
	rules []compiled // managed rules first, then local, each in file order
}

// The kinds of destination, as a rule can name them. How specific each kind is
// comes from destClass, not from the order here.
const (
	destIP = iota
	destExact
	destRange
	destDomain
	destGlob
	destRegex
	destDNS
	destBroadcast
	destMulticast
	destBonjour
	destLocal
	destAny
)

// destClass ranks the kinds of destination, the lower the more specific: an
// exact address or an exact host (one level), then a domain (the deeper
// first), a glob, a regular expression, an address range (the narrower
// first), DNS servers, broadcast, multicast, Bonjour, the local network, any.
// A range as wide as the whole address space is any.
var destClass = [...]int{
	destIP: 0, destExact: 0, destDomain: 1, destGlob: 2, destRegex: 3, destRange: 4,
	destDNS: 5, destBroadcast: 6, destMulticast: 7, destBonjour: 8, destLocal: 9, destAny: 10,
}

// Positions in a rank. A rank is compared from the first to the last place;
// the first place that differs decides, the lower number winning. This is the
// order of the rule precedence: priority, destination, port, protocol, program,
// via, owner or account, direction, action.
const (
	rkPriority = iota
	rkDest
	rkDestSub1
	rkDestSub2
	rkPort
	rkProtocol
	rkProgram
	rkVia
	rkOwner
	rkDirection
	rkAction
	rankLen
)

type rank [rankLen]int

type compiled struct {
	ref  RuleRef
	rank rank

	kind   int // the kind of destination, for matching
	spec   ipSpec
	name   string // exact name, or the domain
	suffix string // "." + domain
	strict bool   // *.domain: below the domain, not the domain itself
	glob   string
	re     *regexp.Regexp
	// namesDomain: the regular expression names a domain (regexNamesDomain)
	namesDomain bool

	uid uint32 // the account of the rule, when it names one

	anyProgram bool
	idKind     byte // 0 none, 's' signer, 'h' sha256
	idValue    string
}

// NewMatcher checks the sets and compiles their rules. A rule carries its own
// origin, every rule of a set must have the same one, and two sets may not have
// the same one.
func NewMatcher(sets ...Set) (*Matcher, error) {
	var managed, local []compiled
	seen := map[Origin]bool{}
	for _, s := range sets {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		if len(s.Rules) == 0 {
			continue
		}
		origin := s.Rules[0].Origin
		for i := range s.Rules {
			if s.Rules[i].Origin != origin {
				return nil, fmt.Errorf("rules: rule %d has another origin than rule 1: a set holds one origin", i+1)
			}
		}
		if seen[origin] {
			return nil, fmt.Errorf("rules: two sets have the origin %s", origin)
		}
		seen[origin] = true
		for i := range s.Rules {
			c, err := compile(i+1, s.Rules[i])
			if err != nil {
				return nil, err
			}
			if origin == OriginManaged {
				managed = append(managed, c)
			} else {
				local = append(local, c)
			}
		}
	}
	return &Matcher{rules: append(managed, local...)}, nil
}

func compile(num int, r Rule) (compiled, error) {
	c := compiled{ref: RuleRef{Origin: r.Origin, Number: num, Rule: r}}
	c.anyProgram = r.Program == "" || r.Program == "*"
	if r.Account != "" {
		uid, ok := parseAccount(r.Account)
		if !ok {
			return c, fmt.Errorf("rules: rule %d: account: %s", num, accountUsage)
		}
		c.uid = uid
	}
	if r.Identity != "" {
		if rest, ok := strings.CutPrefix(r.Identity, "signer:"); ok {
			c.idKind, c.idValue = 's', rest
		} else if rest, ok := strings.CutPrefix(r.Identity, "sha256:"); ok {
			c.idKind, c.idValue = 'h', strings.ToLower(rest)
		}
	}

	rk := &c.rank
	rk[rkPriority] = b2i(!r.Priority)
	rk[rkDest] = destAny
	switch {
	case r.IP != "":
		spec, msg := parseIPSpec(r.IP)
		if msg != "" {
			return c, fmt.Errorf("rules: rule %d: ip: %s", num, msg)
		}
		c.spec = spec
		if spec.lo == spec.hi {
			rk[rkDest] = destIP
		} else {
			rk[rkDest] = destRange
			rk[rkDestSub1] = addrWidth(spec.lo, spec.hi)
		}
	case r.Net != NetNone:
		rk[rkDest] = map[NetClass]int{NetDNS: destDNS, NetBroadcast: destBroadcast, NetMulticast: destMulticast, NetBonjour: destBonjour, NetLocal: destLocal}[r.Net]
	case r.Host != "" && r.Host != "*":
		host := strings.ToLower(r.Host)
		switch r.Match {
		case MatchExact:
			rk[rkDest] = destExact
			c.name = host
		case MatchGlob:
			rk[rkDest] = destGlob
			c.glob = host
			rk[rkDestSub1] = maxHostBytes + 1 - globLiterals(host)
		case MatchRegex:
			re, msg := compileRegex(r.Host)
			if msg != "" {
				return c, fmt.Errorf("rules: rule %d: host: %s", num, msg)
			}
			rk[rkDest] = destRegex
			c.re = re
			c.namesDomain = regexNamesDomain(r.Host)
		default:
			rk[rkDest] = destDomain
			name, strict := strings.CutPrefix(host, "*.")
			c.name, c.suffix, c.strict = name, "."+name, strict
			rk[rkDestSub1] = 128 - (strings.Count(name, ".") + 1)
			rk[rkDestSub2] = b2i(!strict)
		}
	}

	c.kind = rk[rkDest]
	rk[rkDest] = destClass[c.kind]
	if (c.kind == destRange && wholeSpace(c.spec)) || c.matchesEveryName() {
		rk[rkDest], rk[rkDestSub1] = destClass[destAny], 0
	}

	if r.Port.IsAny() {
		rk[rkPort] = 65536
	} else {
		rk[rkPort] = int(r.Port.Hi) - int(r.Port.Lo) + 1
	}
	rk[rkProtocol] = b2i(!r.Protocol.Set)
	switch {
	case !c.anyProgram:
		rk[rkProgram] = 0
	case r.Group != "":
		rk[rkProgram] = 1
	case r.Signed:
		rk[rkProgram] = 2
	default:
		rk[rkProgram] = 3
	}
	rk[rkVia] = b2i(r.Via == "")
	rk[rkOwner] = b2i(r.Owner == OwnerAnyone && r.Account == "")
	rk[rkDirection] = b2i(r.Direction == DirectionAny)
	switch r.Action {
	case ActionDeny:
		rk[rkAction] = 0
	case ActionAllow:
		rk[rkAction] = 1
	case ActionAsk:
		rk[rkAction] = 2
	default:
		rk[rkAction] = 3
	}
	return c, nil
}

// matchesEveryName reports whether a pattern says nothing about the
// destination, so it ranks as any host: a glob that matches every probe name,
// or a regular expression that does not name a domain (regexNamesDomain).
func (c *compiled) matchesEveryName() bool {
	switch c.kind {
	case destGlob:
		return matchesEveryName(func(n string) bool { return globMatch(c.glob, n) })
	case destRegex:
		return !c.namesDomain
	}
	return false
}

// wholeSpace reports whether a range covers every address of its family. It
// says nothing about the destination, so it ranks as any destination.
func wholeSpace(s ipSpec) bool {
	bits := 128
	if s.lo.Is4() {
		bits = 32
	}
	return s.lo.IsUnspecified() && addrWidth(s.lo, s.hi) == bits
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// less reports whether a takes precedence over b.
func (a *compiled) less(b *compiled) bool {
	for i := 0; i < rankLen; i++ {
		if a.rank[i] != b.rank[i] {
			return a.rank[i] < b.rank[i]
		}
	}
	return a.ref.Number < b.ref.Number
}

// Ordered lists every rule in the order of precedence: the managed rules first,
// then the person's, each from the rule that wins down. The slice is a copy.
func (m *Matcher) Ordered() []RuleRef {
	if m == nil {
		return nil
	}
	idx := make([]int, len(m.rules))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(x, y int) bool {
		a, b := &m.rules[idx[x]], &m.rules[idx[y]]
		if a.ref.Origin != b.ref.Origin {
			return a.ref.Origin > b.ref.Origin
		}
		return a.less(b)
	})
	out := make([]RuleRef, len(idx))
	for i, j := range idx {
		out[i] = m.rules[j].ref
	}
	return out
}

// facts are the parts of a connection every rule reads, worked out once.
type facts struct {
	host    string
	hostOK  bool
	ip      netip.Addr
	ipOK    bool
	parents []Program
	// cut tells that parents may exist that the engine does not read: the
	// chain is longer than the engine reads, or the platform does not know
	// it whole.
	cut bool

	broadcast, multicast, bonjour bool
}

var (
	bonjourV4 = netip.MustParseAddr("224.0.0.251")
	bonjourV6 = netip.MustParseAddr("ff02::fb")
	limitedV4 = netip.MustParseAddr("255.255.255.255")
)

func newFacts(c *Connection) facts {
	f := facts{broadcast: c.Broadcast}
	host := strings.TrimSuffix(strings.ToLower(c.Host), ".")
	if host != "" && len(host) <= maxHostBytes {
		f.host, f.hostOK = host, true
	}
	if c.IP.IsValid() {
		ip := c.IP.WithZone("").Unmap()
		f.ip, f.ipOK = ip, true
		f.broadcast = f.broadcast || ip == limitedV4
		f.multicast = ip.IsMulticast()
		f.bonjour = ip == bonjourV4 || ip == bonjourV6
	}
	f.parents, f.cut = c.Parents, !c.ParentsKnown
	if len(f.parents) > maxParents {
		f.parents, f.cut = f.parents[:maxParents], true
	}
	return f
}

// Match decides a connection. It never panics, whatever the connection holds.
//
// Within one set the rule that wins is the one that comes first by the
// precedence of Ordered. A managed rule that denies is final. Otherwise a rule
// of the person's own may only tighten a managed verdict: it wins when it is
// stricter (deny over ask over allow), and loses when it is not.
func (m *Matcher) Match(q Query, c Connection) Decision {
	var d Decision
	if m == nil {
		return d
	}
	f := newFacts(&c)
	var managed, local candidate
	for i := range m.rules {
		r := &m.rules[i]
		rule := &r.ref.Rule
		if rule.Off || (rule.Profile != "" && rule.Profile != q.Profile) {
			continue
		}
		life := r.life(&q)
		if life == fitNo {
			continue
		}
		how := both(life, r.matches(&c, &f))
		if how == fitNo {
			continue
		}
		if q.Inactive != nil && q.Inactive(r.ref) {
			continue
		}
		switch rule.Action {
		case ActionHide:
			d.Hide = true
		case ActionNotify:
			d.Notify = true
		default:
			best := &local
			if r.ref.Origin == OriginManaged {
				best = &managed
			}
			if best.rule == nil || r.less(best.rule) {
				*best = candidate{r, how == fitBlind}
			}
		}
	}
	win := managed
	switch {
	case managed.rule == nil:
		win = local
	case local.rule != nil && local.verdict().strictness() > managed.verdict().strictness():
		win = local
	}
	if win.rule != nil {
		d.Matched = true
		d.Verdict = win.verdict()
		d.Origin = win.rule.ref.Origin
		d.Number = win.rule.ref.Number
		d.Rule = win.rule.ref.Rule
		d.Unknown = win.blind
	}
	return d
}

// candidate is the rule that wins within one tier so far.
type candidate struct {
	rule  *compiled
	blind bool // it matched only because a fact of a program was not known
}

// verdict is the action of the rule, or deny when the rule matched only
// because a fact was not known. Such a rule outranks the rules the true
// program would match only by its precedence, not by what the program is, so
// its own action could be looser than theirs (an ask that names another
// program, over a deny for any program). Deny is never looser.
func (c candidate) verdict() Action {
	if c.blind {
		return ActionDeny
	}
	return c.rule.ref.Rule.Action
}

// life is whether the rule is still live: fitYes when it is, fitNo when it
// has ended. When the life cannot be shown (no clock, a span with no start,
// an event nobody can confirm) it is not known, and the rule fails closed as
// notKnown says. A rule with an end time that is known to have passed has
// ended whatever it does.
func (r *compiled) life(q *Query) fit {
	rule := &r.ref.Rule
	switch e := rule.Expires; e.Kind {
	case ExpiresAt:
		if q.Now.IsZero() {
			return notKnown(rule.Action)
		}
		return fitOf(q.Now.Before(e.End))
	case ExpiresOnQuit, ExpiresOnLogout, ExpiresOnRestart:
		if q.Inactive == nil {
			return notKnown(rule.Action)
		}
	case ExpiresAfter:
		// A span has no start. NewMatcher refuses it; this is a second lock.
		return notKnown(rule.Action)
	}
	return fitYes
}

// fit is how a rule matches a connection.
type fit uint8

const (
	fitNo fit = iota
	// fitBlind: the rule matches only because a fact it reads is not known.
	fitBlind
	// fitYes: the rule matches by what is known.
	fitYes
)

// fitOf turns a comparison of known facts into a fit.
func fitOf(ok bool) fit {
	if ok {
		return fitYes
	}
	return fitNo
}

// both is the fit of a rule that needs a and b.
func both(a, b fit) fit { return min(a, b) }

// either is the fit of a rule that needs a or b.
func either(a, b fit) fit { return max(a, b) }

// notKnown is the fit of a rule with action a when a fact it reads is not
// known. A rule that holds back (deny, ask) or draws attention (notify)
// matches whatever the fact is: a program must not escape a deny because the
// platform could not name it, or by starting itself through a long chain of
// shells. A rule that lets a connection pass, or hides it, does not match
// what it cannot see.
func notKnown(a Action) fit {
	switch a {
	case ActionDeny, ActionAsk, ActionNotify:
		return fitBlind
	}
	return fitNo
}

func (r *compiled) matches(c *Connection, f *facts) fit {
	rule := &r.ref.Rule
	a := rule.Action
	how := fitYes
	if rule.Direction != DirectionAny {
		switch c.Direction {
		case DirectionOut, DirectionIn:
			how = fitOf(c.Direction == rule.Direction)
		default:
			how = notKnown(a)
		}
	}
	if rule.Owner != OwnerAnyone {
		want := AccountMe
		if rule.Owner == OwnerSystem {
			want = AccountSystem
		}
		switch c.Account {
		case AccountOther, AccountMe, AccountSystem:
			how = both(how, fitOf(c.Account == want))
		default:
			how = both(how, notKnown(a))
		}
	}
	if rule.Account != "" {
		how = both(how, r.accountMatches(c))
	}
	if how == fitNo || !rule.Protocol.matches(c.Protocol) {
		return fitNo
	}
	if !rule.Port.IsAny() {
		if c.Port == 0 && hasPorts(c.Protocol) {
			how = both(how, notKnown(a))
		} else {
			how = both(how, fitOf(rule.Port.Contains(c.Port)))
		}
	}
	if how == fitNo {
		return fitNo
	}
	how = both(how, r.programMatches(c, f))
	if how == fitNo {
		return fitNo
	}
	return both(how, r.destMatches(c, f))
}

// accountMatches reads the account of the rule against the one of c. A user
// id that is not known is read like any fact that is not known. A
// subordinate id counts as its login only for a rule that notKnown would
// match, never for one that lets a connection pass or hides it.
func (r *compiled) accountMatches(c *Connection) fit {
	blind := notKnown(r.ref.Rule.Action)
	switch {
	case !c.UIDKnown:
		return blind
	case c.UID == r.uid:
		return fitYes
	case c.LoginUnknown:
		return blind
	case c.Login == r.uid && blind != fitNo:
		return fitYes
	}
	return fitNo
}

// hasPorts reports whether a connection of protocol p has ports, or may
// have them because p is not known.
func hasPorts(p uint8) bool {
	switch p {
	case 0, ProtocolTCP, ProtocolUDP, protocolDCCP, protocolSCTP, protocolUDPLite:
		return true
	}
	return false
}

// IP protocols with ports that the engine has no name for.
const (
	protocolDCCP    uint8 = 33
	protocolSCTP    uint8 = 132
	protocolUDPLite uint8 = 136
)

func (r *compiled) programMatches(c *Connection, f *facts) fit {
	rule := &r.ref.Rule
	switch {
	case rule.Via != "":
		tool := sameProgram(rule.Via, &c.Program, rule.Action)
		if tool == fitNo {
			return fitNo
		}
		via := fitNo
		for i := range f.parents {
			via = either(via, r.namedOrGrouped(&f.parents[i]))
		}
		if f.cut {
			via = either(via, notKnown(rule.Action))
		}
		return both(tool, via)
	case !r.anyProgram:
		got := r.namedAndPinned(&c.Program)
		if rule.Children {
			for i := range f.parents {
				got = either(got, r.namedAndPinned(&f.parents[i]))
			}
			if f.cut {
				got = either(got, notKnown(rule.Action))
			}
		}
		return got
	case rule.Group != "":
		return hasGroup(&c.Program, rule.Group, rule.Action)
	case rule.Signed:
		switch c.Program.Signature {
		case SignatureValid:
			return fitYes
		case SignatureNone:
			return fitNo
		}
		// SignatureUnknown, or a value past the known states.
		return notKnown(rule.Action)
	}
	return fitYes
}

// namedOrGrouped is the program side of a via rule: the program or the group
// of the rule, read against one program of the parent chain.
func (r *compiled) namedOrGrouped(p *Program) fit {
	if !r.anyProgram {
		return sameProgram(r.ref.Rule.Program, p, r.ref.Rule.Action)
	}
	return hasGroup(p, r.ref.Rule.Group, r.ref.Rule.Action)
}

// namedAndPinned reads the program of a rule and its identity pin against a
// program. A pin to a signer or a hash that the program's facts cannot show
// is read like an unknown program: a rule that holds back matches by the
// program alone. So it does when the file has another hash: whoever can
// replace the file must not get out of a deny that way. The pin to a hash
// only ever narrows a rule that lets pass or hides.
func (r *compiled) namedAndPinned(p *Program) fit {
	a := r.ref.Rule.Action
	named := sameProgram(r.ref.Rule.Program, p, a)
	if named == fitNo {
		// Design 4.7: a Nix or Homebrew path of another version is the same
		// program only when the identity pin of the rule matches by what is
		// known. A rule without a pin keeps its exact path.
		if r.idKind != 0 && p.Path != "" && sameStoreProgram(r.ref.Rule.Program, p.Path) && r.pin(p) == fitYes {
			return fitYes
		}
		return fitNo
	}
	pin := r.pin(p)
	if pin == fitNo && r.idKind == 'h' && notKnown(a) != fitNo {
		pin = fitYes
	}
	return both(named, pin)
}

// pin reads the identity pin of a rule against a program. A pin to a signer
// or a hash that the program's facts cannot show is read like an unknown
// program.
func (r *compiled) pin(p *Program) fit {
	a := r.ref.Rule.Action
	pin := fitYes
	switch r.idKind {
	case 's':
		switch {
		case p.Signature == SignatureNone:
			pin = fitNo
		case p.Signature != SignatureValid || p.Signer == "":
			// SignatureUnknown, a value past the known states, or no signer.
			pin = notKnown(a)
		default:
			pin = fitOf(p.Signer == r.idValue)
		}
	case 'h':
		if p.Hash == "" {
			pin = notKnown(a)
		} else {
			pin = fitOf(strings.EqualFold(p.Hash, r.idValue))
		}
	}
	return pin
}

// hasGroup reports whether a program is in a group. A program with neither a
// path nor an identifier is not known at all, so neither are its groups.
func hasGroup(p *Program, group string, a Action) fit {
	if p.Path == "" && p.ID == "" {
		return notKnown(a)
	}
	return fitOf(slices.Contains(p.Groups, group))
}

// sameProgram compares the program of a rule with a program: a path, or an
// identifier. A Windows path is compared without regard to case or to the
// kind of slash. When the program lacks the field the rule names (the path
// for a path, the identifier for an identifier), a rule with action a that
// holds back matches as if the program were the one it names. A program known
// to have no path matches no rule by path, and one known to have no
// identifier no rule by identifier.
func sameProgram(rule string, p *Program, a Action) fit {
	if strings.ContainsAny(rule, `/\`) {
		if p.Path == "" {
			if p.NoPath {
				return fitNo
			}
			return notKnown(a)
		}
		if isWindowsPath(rule) {
			return fitOf(strings.EqualFold(windowsSlashes(rule), windowsSlashes(p.Path)))
		}
		return fitOf(rule == p.Path)
	}
	if p.ID == "" {
		if p.NoID {
			return fitNo
		}
		return notKnown(a)
	}
	return fitOf(rule == p.ID)
}

func isWindowsPath(s string) bool {
	return strings.HasPrefix(s, `\\`) || (len(s) >= 3 && isASCIILetter(s[0]) && s[1] == ':' && (s[2] == '\\' || s[2] == '/'))
}

func windowsSlashes(s string) string { return strings.ReplaceAll(s, "/", `\`) }

func (r *compiled) destMatches(c *Connection, f *facts) fit {
	switch r.kind {
	case destIP, destRange:
		if !f.ipOK {
			// The platform did not say where the connection goes.
			return notKnown(r.ref.Rule.Action)
		}
		if f.ip.Is4() != r.spec.lo.Is4() {
			return fitNo
		}
		if r.spec.isCIDR {
			return fitOf(r.spec.prefix.Contains(f.ip))
		}
		return fitOf(f.ip.Compare(r.spec.lo) >= 0 && f.ip.Compare(r.spec.hi) <= 0)
	case destExact, destDomain, destGlob, destRegex:
		if !f.hostOK {
			if c.Host == "" && c.NoHost {
				return fitNo
			}
			// No name seen, or one too long to be a name.
			return notKnown(r.ref.Rule.Action)
		}
		return fitOf(r.hostMatches(f.host))
	case destDNS:
		return fitOf(c.DNS)
	case destBroadcast:
		return fitOf(f.broadcast)
	case destMulticast:
		return fitOf(f.multicast)
	case destBonjour:
		return fitOf(f.bonjour)
	case destLocal:
		switch c.Locality {
		case LocalityLocal:
			return fitYes
		case LocalityRemote:
			return fitNo
		}
		// The platform did not say, whatever the address.
		return notKnown(r.ref.Rule.Action)
	}
	return fitYes
}

// hostMatches reads a known host against the host of the rule.
func (r *compiled) hostMatches(host string) bool {
	switch r.kind {
	case destExact:
		return host == r.name
	case destDomain:
		return (!r.strict && host == r.name) || strings.HasSuffix(host, r.suffix)
	case destGlob:
		return globMatch(r.glob, host)
	}
	return r.re.MatchString(host)
}
