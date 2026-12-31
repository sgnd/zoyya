package rules

import (
	"net/netip"
	"time"
)

// Limits. They bound what a rules file can make the engine do.
const (
	// MaxFileBytes is the largest rules file Parse reads.
	MaxFileBytes = 4 << 20
	// MaxRules is the most rules one file may hold.
	MaxRules = 20000
	// MaxRegexRules is the most rules that may match a host with a regular expression.
	MaxRegexRules = 64
	// MaxGlobRules is the most rules that may match a host with a glob. With
	// globs of at most maxGlobBytes, all of them together cost a connection
	// about as much as MaxRegexRules expressions do.
	MaxGlobRules = 256
	// MaxFaults is the most faults one error lists. The rest are counted.
	MaxFaults = 100

	maxNesting      = 8
	maxKeyBytes     = 128
	maxProgramBytes = 4096
	maxHostBytes    = 253
	maxLabelBytes   = 63
	maxRegexBytes   = 256
	maxRegexSteps   = 500
	maxGlobBytes    = 128
	maxGlobStars    = 8
	maxNoteBytes    = 1024
	maxNameBytes    = 64
	maxIdentityLen  = 256
	maxParents      = 64
)

// Direction is the way a connection goes. The zero value is any.
type Direction uint8

// The directions of a rule.
const (
	DirectionAny Direction = iota
	DirectionOut
	DirectionIn
)

var directionNames = [...]string{"any", "out", "in"}

func (d Direction) String() string { return enumName(directionNames[:], uint8(d)) }

// Owner is who a rule is for. The zero value is anyone.
type Owner uint8

// The owners of a rule.
const (
	OwnerAnyone Owner = iota
	OwnerMe
	OwnerSystem
)

var ownerNames = [...]string{"anyone", "me", "system"}

func (o Owner) String() string { return enumName(ownerNames[:], uint8(o)) }

// Account is who runs the program of a connection, as the platform layer
// resolves it. The zero value is not known, and so is any value past
// AccountSystem.
type Account uint8

// The accounts of a connection.
const (
	AccountUnknown Account = iota
	// AccountOther: somebody else than the person and the system.
	AccountOther
	AccountMe
	AccountSystem
)

// Locality says whether the remote end of a connection is on a network the
// machine is attached to. Only the platform knows those networks. The zero
// value is unknown.
type Locality uint8

// The localities of a connection.
const (
	LocalityUnknown Locality = iota
	// LocalityLocal: the remote end is on a network the machine is attached to.
	LocalityLocal
	// LocalityRemote: the remote end is not.
	LocalityRemote
)

// NetClass is a kind of destination that is not one address or name.
// The zero value is none.
type NetClass uint8

// The classes of destination, from the most specific to the least in the
// order of precedence.
const (
	NetNone NetClass = iota
	NetDNS
	NetBroadcast
	NetMulticast
	NetBonjour
	NetLocal
)

var netNames = [...]string{"", "dns", "broadcast", "multicast", "bonjour", "local"}

func (n NetClass) String() string { return enumName(netNames[:], uint8(n)) }

// HostMatch is how a rule reads its host. The zero value is domain.
type HostMatch uint8

// The ways to read a host.
const (
	// MatchDomain: example.com is that name and every name below it;
	// *.example.com is every name below it but not example.com.
	MatchDomain HostMatch = iota
	// MatchExact: that name only.
	MatchExact
	// MatchGlob: * is any run of characters, ? is one character.
	MatchGlob
	// MatchRegex: a regular expression, anchored, case blind, linear time.
	MatchRegex
)

var matchNames = [...]string{"domain", "exact", "glob", "regex"}

func (m HostMatch) String() string { return enumName(matchNames[:], uint8(m)) }

// Action is what a rule does. The zero value is not an action: a rule needs one.
//
// Allow, deny and ask decide a connection. Hide and notify never decide: they
// only mark a connection the rule matches, so they cannot loosen anything.
type Action uint8

// The actions of a rule.
const (
	ActionNone Action = iota
	ActionAllow
	ActionDeny
	ActionAsk
	ActionHide
	ActionNotify
)

var actionNames = [...]string{"", "allow", "deny", "ask", "hide", "notify"}

func (a Action) String() string { return enumName(actionNames[:], uint8(a)) }

// strictness orders the verdicts by how much they hold back: deny, then ask,
// then allow.
func (a Action) strictness() int {
	switch a {
	case ActionDeny:
		return 3
	case ActionAsk:
		return 2
	case ActionAllow:
		return 1
	}
	return 0
}

// Origin says where a rule came from. A higher tier wins, and a lower tier
// cannot loosen what a higher tier decided. The zero value is the person's own.
type Origin uint8

// The origins of a rule.
const (
	OriginLocal Origin = iota
	OriginManaged
)

var originNames = [...]string{"local", "managed"}

func (o Origin) String() string { return enumName(originNames[:], uint8(o)) }

// Mode is what the daemon does with a connection no rule decides.
type Mode string

// The modes. The empty mode means the file does not set one.
const (
	ModeSilentAllow Mode = "silent-allow"
	ModeSilentDeny  Mode = "silent-deny"
	ModeAsk         Mode = "ask"
	ModeBlockAll    Mode = "block-all"
)

func (m Mode) valid() bool {
	switch m {
	case "", ModeSilentAllow, ModeSilentDeny, ModeAsk, ModeBlockAll:
		return true
	}
	return false
}

// Names of program groups.
const (
	GroupSystem     = "system"
	GroupSimulators = "simulators"
)

// IP protocol numbers the engine knows by name.
const (
	ProtocolICMP   uint8 = 1
	ProtocolTCP    uint8 = 6
	ProtocolUDP    uint8 = 17
	ProtocolICMPv6 uint8 = 58
)

// Port is one port or a range. The zero value is any port.
type Port struct{ Lo, Hi uint16 }

// IsAny reports whether the port is unset.
func (p Port) IsAny() bool { return p == Port{} }

// Contains reports whether port is in the range. An unset Port contains every
// port, 0 included. Match reads a 0 on a connection as a port that is not
// known when the protocol has ports or is not known.
func (p Port) Contains(port uint16) bool {
	if p.IsAny() {
		return true
	}
	return port >= p.Lo && port <= p.Hi
}

// Protocol is an IP protocol. The zero value is any.
type Protocol struct {
	Set    bool
	Number uint8
}

func (p Protocol) matches(n uint8) bool {
	if !p.Set {
		return true
	}
	if p.Number == ProtocolICMP {
		return n == ProtocolICMP || n == ProtocolICMPv6
	}
	return n == p.Number
}

// Rule is one rule of rules.toml. The zero value of every field is the
// default, so Rule{Action: ActionDeny} is a rule that denies everything.
// Every field is a value: a Rule can be copied freely.
type Rule struct {
	// ID names the rule for good. A position changes when a rule is removed;
	// the id does not, so the daemon can keep what it knows about a rule under
	// it. It is optional in a file, and unique when present; zoyyad gives
	// every local rule without one an id (NewID) and writes it back.
	ID string

	// Program is a path, a program identifier, or "*" for any program.
	Program string
	// Group is a program group (GroupSystem, GroupSimulators), instead of Program.
	Group string
	// Via names the program that makes the connection when Program (or Group)
	// is the program acting through it, as in "Terminal via ping".
	Via string
	// Children makes Program cover the programs it started.
	Children bool
	// Identity pins the program: "signer:<name>" or "sha256:<64 hex digits>".
	// A hash limits an allow or hide alone: a deny, ask or notify holds for
	// the program at its path also after its file changed.
	Identity string
	// Signed limits a rule for any program to programs with a valid signature.
	Signed bool

	Owner Owner
	// Account limits the rule to one user account of the machine: its user
	// id in decimal, "" for every account. A name is resolved by the daemon
	// before it reaches a rule, so a login renamed or made anew under
	// another id never moves a rule. It is not used together with Owner.
	Account   string
	Direction Direction

	// Host, IP and Net are the destination; at most one is set.
	Host  string
	Match HostMatch
	IP    string
	Net   NetClass
	// Filter is a packet filter expression. It is not supported yet and a
	// rule that has one is refused.
	Filter string

	Port     Port
	Protocol Protocol

	Action  Action
	Expires Expiry

	// Off switches the rule off. The file key is enabled.
	Off       bool
	Priority  bool
	Protected bool
	Profile   string
	Note      string

	// Origin is where the rule came from. The file does not carry it: the
	// caller says it when it parses.
	Origin Origin
}

// Set is the content of a rules file.
type Set struct {
	Mode  Mode
	Rules []Rule
}

// Signature is what the platform layer knows of the code signature of a
// program. The zero value is unknown, and so is any value past
// SignatureValid.
type Signature uint8

// The states of a signature.
const (
	SignatureUnknown Signature = iota
	// SignatureNone: the program has no valid signature.
	SignatureNone
	// SignatureValid: the signature is valid, and Signer names who signed.
	// A signature that names no signer (an ad-hoc signature) says nothing
	// about who made the program: the platform reports it as SignatureNone.
	SignatureValid
)

// Program is what the platform layer knows about a program that takes part in
// a connection. An empty field is a fact the platform does not know, and so
// is a Signature other than SignatureNone and SignatureValid.
type Program struct {
	Path string
	// NoPath tells that the program is known to have no path, as a socket
	// the kernel itself opens. When it is false, an empty Path is not known.
	// It is read only when Path is empty.
	NoPath bool
	ID     string
	// NoID tells that the program is known to have no identifier. When it
	// is false, an empty ID is not known. It is read only when ID is empty.
	NoID      bool
	Hash      string // sha256, hex
	Signer    string
	Signature Signature
	Groups    []string
}

// Connection is one connection, as the platform layer describes it.
type Connection struct {
	// Direction is out or in; any other value is not known.
	Direction Direction
	// Program makes the connection; Parents are the programs that started it,
	// the nearest first. Only the first 64 count.
	Program Program
	Parents []Program
	// ParentsKnown tells that Parents is the whole chain. When it is false,
	// programs the platform does not know may have started this one.
	ParentsKnown bool
	Account      Account
	// UID is the user id of the process that made the connection, read only
	// when UIDKnown is set. Login is the user id of the login it counts as:
	// the owner of the range of subordinate ids UID is in (a rootless
	// container), else UID itself. A rule by account that holds back or
	// notifies reads both, so an account cannot leave its deny through a
	// container; one that allows or hides reads UID alone.
	UID, Login uint32
	UIDKnown   bool
	// LoginUnknown tells that UID is a subordinate id whose login the
	// platform cannot tell. A rule by account that holds back or notifies
	// then matches as for any fact that is not known.
	LoginUnknown bool
	// Host is the name seen for the remote end, "" when it is not known.
	Host string
	// NoHost tells that the remote end is known to have no name. When it is
	// false, an empty Host is not known. It is read only when Host is empty.
	NoHost bool
	// IP is the remote address. Port is the port of the server side: the remote
	// port of an outgoing connection, the local port of an incoming one. A 0
	// is not known, unless the protocol is known to have no ports.
	IP       netip.Addr
	Port     uint16
	Protocol uint8
	// DNS tells that the remote end is a DNS server the machine uses.
	DNS bool
	// Broadcast tells that the remote end is a broadcast address of the
	// network the connection goes out on. Only the platform knows the subnet;
	// the engine itself knows only 255.255.255.255.
	Broadcast bool
	// Locality tells whether the remote end is on a network the machine is
	// attached to; a net = "local" rule reads it. When it is unknown, a local
	// rule that allows does not match, and one that denies or asks matches
	// any address and decides as deny: unknown state fails closed.
	Locality Locality
}

// Query is what a match depends on besides the connection.
type Query struct {
	// Profile is the active profile. Rules of another profile do not apply.
	Profile string
	// Now is the time of the decision. A rule with an end time that has passed
	// does not apply. Without Now the end of a rule cannot be shown, so an
	// allow or hide rule with an end time does not apply, a deny or ask rule
	// with one decides as deny, and a notify rule still marks: a caller that
	// forgets the clock never loosens anything.
	Now time.Time
	// Inactive is asked for every rule that would apply; a rule it reports is
	// skipped. The daemon uses it for the rules that end with an event (quit,
	// logout, restart), which only it can know. Without it a rule of that
	// kind is read like one with an end time and no clock.
	Inactive func(RuleRef) bool
}

// RuleRef names a rule and holds a copy of it.
type RuleRef struct {
	Origin Origin
	// Number is the position of the rule in its file, counted from 1.
	Number int
	Rule   Rule
}

// Decision is the result of a match.
type Decision struct {
	// Matched is true when a rule gave a verdict. When it is false the mode decides.
	Matched bool
	// Verdict is allow, deny or ask; it is set only when Matched.
	Verdict Action
	// Origin, Number and Rule name the rule that decided.
	Origin Origin
	Number int
	Rule   Rule
	// Unknown tells that the rule that decided matched only because a fact it
	// reads was not known: of the program or its parents, the account, the
	// direction, the port, the host, the locality, or whether the rule is
	// still live. The verdict is then deny,
	// whatever the action of the rule, and the rule may name a program other
	// than the one that connected.
	Unknown bool
	// Hide and Notify tell that a rule with that action matched.
	Hide   bool
	Notify bool
}

func enumName(names []string, i uint8) string {
	if int(i) < len(names) {
		return names[i]
	}
	return "unknown"
}

// MaxExpirySpan is the longest span a rule may live for.
const MaxExpirySpan = 366 * 24 * time.Hour
