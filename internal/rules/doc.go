// Package rules is the rule engine of zoyya: the rules.toml file, its
// validation, and the decision about one connection.
//
// The package has no platform code. It imports no operating system package,
// opens no file and uses no cgo: the daemon hands it bytes and a description
// of a connection, and gets back a decision. That keeps it testable on every
// platform with the same test list.
//
// # The file
//
// Parse reads rules.toml and Marshal writes it. A file holds an optional mode
// and a list of [[rule]] tables:
//
//	mode = "ask"
//
//	[[rule]]
//	program = "/usr/bin/curl"
//	host = "*.example.com"
//	port = 443
//	action = "allow"
//
// The keys of a rule are id, program, group, via, children, identity, signed,
// owner, account, direction, host, match, ip, net, port, protocol, action,
// expires, enabled, priority, protected, profile and note. Every key but
// action has a default, so a rule names its action and what it limits. When
// the rules of a file have faults, Parse refuses the file and lists the faults
// together, each naming the rule and the key, up to MaxFaults (100);
// ValidationError counts the rest. A file that is not TOML, or that goes over
// a limit, is refused at the first such fault.
//
// Before the TOML library reads a file, Parse refuses a file larger than
// MaxFileBytes (4 MiB), one whose arrays and inline tables nest deeper than 8
// levels, and one with a key of more than 8 parts or 128 bytes, counted with
// its table and the inline tables it sits in; a table name has the same
// limits. A rules file needs far less. The library stores the whole path of every key, so these
// limits keep the work of reading a file in step with its size. Such a file
// is refused whole with a LimitError, which matches ErrTooLarge.
//
// # Matching and precedence
//
// NewMatcher compiles a set, and Matcher.Match decides a Connection. When
// several rules match, the first of these that differs decides, the first
// being the most important:
//
//  1. a rule with priority,
//  2. the most specific destination: one IP or an exact host (one level; a
//     range of one address is one IP), a domain (the one with more labels
//     first, and at the same depth *.example.com before example.com), a glob
//     (the one with more characters that are not * or ? first), a regular
//     expression, a range or CIDR (the narrower first, so a range never beats
//     a name), DNS servers, broadcast, multicast, Bonjour, the local network,
//     any. A range of the whole address space (0.0.0.0/0, ::/0) is any,
//  3. the narrower port range,
//  4. a named protocol over any,
//  5. a named program, then a program group, then any signed program, then
//     any program,
//  6. a via pair over a single program,
//  7. a named owner or account over anyone,
//  8. a named direction over any,
//  9. deny over allow over ask.
//
// When all of that is equal, the rule that comes first in the file wins.
// Hide and notify rules never decide: they never pass or deny a connection,
// they change only what is shown (hide) or told (notify). The verdict comes
// from the allow, deny and ask rules alone.
//
// # Hosts
//
// A host is read as a domain (example.com is that name and every name below
// it; *.example.com is every name below it), as an exact name, as a glob or as
// a regular expression. A glob is matched against the whole name, blind to
// case: * is any run of characters within one label and ? is any one
// character, neither crossing a dot, so example.* matches example.com and not
// example.attacker.net. A glob ranks as a glob, except one that matches each
// of a fixed set of unrelated probe names: it ranks as any host, below every
// address range, so a deny on a range beats it. A regular expression ranks as
// a regular expression only when it names a domain: the whole pattern is fixed
// text (localhost), or it ends with fixed text that holds a dot and a label
// after it (.+\.example\.com, .+\.com). Any other regular expression, also one
// that misses a few names ([a-z0-9.-]{2,}), ranks as any host.
// Write a pattern as narrow as you mean it.
//
// Regular expressions are RE2, which runs in time linear in the host, are
// anchored at both ends, blind to case, and at most 256 bytes and 500 program
// steps; at most 64 rules of a file (MaxRegexRules) may use one. A glob is at
// most 128 bytes with at most 8 stars; at most 256 rules of a file
// (MaxGlobRules) may use one. Both counts come before the pattern of a rule is
// checked, so a rule past a count is refused without being compiled.
//
// # Networks
//
// Only the platform knows which networks the machine is on, so it says so in
// the Connection. net = "broadcast" matches 255.255.255.255 and what the
// platform marks as a broadcast (Connection.Broadcast). net = "local" matches
// what the platform says is on a network the machine is attached to
// (Connection.Locality). When the platform does not say, a local rule that
// allows does not match, and one that denies or asks matches any address and
// decides as deny: unknown state fails closed.
//
// # Facts that are not known
//
// The platform may leave a fact of a connection unknown: the account
// (AccountUnknown for owner, UIDKnown not set for account), the direction (DirectionAny), the port (0, when the
// protocol has ports or is not known), the address (the zero netip.Addr),
// the host ("" unless Connection.NoHost says the remote end has no name) and
// the locality. A rule limited by such a fact (owner, account, direction, port, ip,
// host, net = "local") reads it like an unknown fact of a program, below.
//
// # Programs
//
// The platform says what it knows of the program of a connection and of the
// programs that started it. A fact it leaves empty is not known: the path
// (unless Program.NoPath says the program has none, as a socket of the kernel
// itself, and then a rule by path does not match it), the
// identifier (unless Program.NoID says the program has none, and then a rule
// by identifier does not match it), the hash, the signer, a Signature other
// than SignatureNone and SignatureValid, the groups of a program with neither
// a path nor an identifier, and the parents beyond those given when
// Connection.ParentsKnown is false or beyond the first 64. A rule that reads
// such a fact (program, group, via, children, identity, signed) and denies or
// asks matches whatever the fact is; one that allows does not match. A notify
// rule still marks the connection and a hide rule does not hide it. A rule
// that wins only that way decides as deny, whatever its action, and
// Decision.Unknown says so: an ask that names another program must not take
// the place of a deny the true program would meet. So a program cannot escape
// a deny because the platform could not name it. Rules with no program, group
// or signed read no fact of the program and are not changed by it. The cost: a
// rule that denies or asks about one named program, with nothing else to limit
// it, denies every connection whose program is not known.
//
// A path in the Nix store (/nix/store/<hash>-<name>-<version>/...) or a
// Homebrew Cellar (<prefix>/Cellar/<formula>/<version>/...) carries the
// version of its package. A rule on such a path with an identity matches the
// same program of another version when the identity matches by what is
// known, so a pinned rule survives an upgrade. Only the hash and the version
// are ignored: the name, any text after the version (curl-8.5.0-dev is
// another package), the prefix and the file inside the package must be the
// same, and a path with an empty, "." or ".." part is read exactly. A rule
// with a path and no identity matches that exact path, version included.
//
// An identity of the form sha256:<hash> pins a rule to one content of the
// program's file. An allow or hide matches only while the file has that hash.
// A deny, ask or notify matches the program at its path whatever the hash, so
// replacing the file does not end it.
//
// # Tiers
//
// A rule has an Origin. Rules of OriginManaged sit above the person's own.
// A managed deny is final. Any other managed verdict stands unless a local
// rule is stricter (deny over ask over allow), so a person can tighten what
// is managed and never loosen it. Nothing else of management lives here.
//
// # Expiry
//
// A temporary rule ends at an absolute time (expires = "2026-12-14T10:05:00Z",
// UTC), so no state has to survive for it to end. A person types a span (5m);
// ParseExpiry reads it and Expiry.Resolve fixes its end at the moment of
// writing. A rule file refuses a span, because a span with no start would
// never end. Match needs Query.Now for a rule with an end time, and
// Query.Inactive for a rule that ends with an event (quit, logout, restart).
// Without them the life of the rule is not known: an allow or hide is skipped,
// a deny or ask decides as deny, a notify still marks. Unknown state fails
// closed. With the callback the daemon says which are live. Each rule
// may have an id (letters, digits, hyphen, underscore, dot; unique in its
// file) that the daemon keeps its state under, since a position changes when a
// rule is removed.
package rules
