package rules

import (
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// matcherFor parses one local rules file and builds a matcher.
func matcherFor(t *testing.T, src string) *Matcher {
	t.Helper()
	set, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m, err := NewMatcher(set)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	return m
}

// baseConn is a connection every test changes one part of. Every fact of its
// program is known, and so is the whole chain of parents (none).
func baseConn() Connection {
	return Connection{
		Direction:    DirectionOut,
		Program:      Program{Path: "/usr/bin/curl", ID: "curl", Signature: SignatureValid, Signer: "Example Corp (ABCDE12345)", Hash: strings.Repeat("ab", 32)},
		ParentsKnown: true,
		Account:      AccountMe,
		Host:         "a.example.com",
		IP:           netip.MustParseAddr("203.0.113.7"),
		Port:         443,
		Protocol:     ProtocolTCP,
	}
}

func TestMatchAttributes(t *testing.T) {
	cases := []struct {
		name   string
		rule   string // body of one rule; the action is added
		change func(*Connection)
		want   bool
	}{
		// the empty rule matches everything
		{"empty rule", ``, nil, true},

		// direction
		{"direction out", `direction = "out"`, nil, true},
		{"direction out against in", `direction = "out"`, func(c *Connection) { c.Direction = DirectionIn }, false},
		{"direction in", `direction = "in"`, func(c *Connection) { c.Direction = DirectionIn }, true},
		{"direction in against out", `direction = "in"`, nil, false},
		{"direction any matches in", ``, func(c *Connection) { c.Direction = DirectionIn }, true},

		// program by path and by id
		{"program path", `program = "/usr/bin/curl"`, nil, true},
		{"program path other", `program = "/usr/bin/wget"`, nil, false},
		{"program path is case sensitive", `program = "/usr/bin/CURL"`, nil, false},
		{"program id", `program = "curl"`, nil, true},
		{"program id other", `program = "wget"`, nil, false},
		{"program id is not a path suffix", `program = "url"`, nil, false},
		{"program id given, NoID is not read", `program = "curl"`, func(c *Connection) { c.Program.NoID = true }, true},
		{"program wildcard", `program = "*"`, nil, true},
		{"program windows path folds case", `program = 'C:\Tools\Tool.exe'`, func(c *Connection) { c.Program = Program{Path: `c:\tools\tool.EXE`} }, true},
		{"program windows path slashes", `program = 'C:/Tools/Tool.exe'`, func(c *Connection) { c.Program = Program{Path: `C:\Tools\Tool.exe`} }, true},
		{"a deny matches a program that is not known", `program = "/usr/bin/curl"`, func(c *Connection) { c.Program = Program{} }, true},

		// children
		{"program is a parent without children", `program = "/bin/zsh"`, func(c *Connection) { c.Parents = []Program{{Path: "/bin/zsh"}} }, false},
		{"program is a parent with children", "program = \"/bin/zsh\"\nchildren = true", func(c *Connection) { c.Parents = []Program{{Path: "/bin/sh"}, {Path: "/bin/zsh"}} }, true},
		{"children still matches the program itself", "program = \"/usr/bin/curl\"\nchildren = true", nil, true},
		{"children without a matching parent", "program = \"/bin/zsh\"\nchildren = true", func(c *Connection) { c.Parents = []Program{{Path: "/bin/sh"}} }, false},

		// via: the program acts through a tool
		{"via matches", "program = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"", func(c *Connection) { c.Parents = []Program{{Path: "/bin/zsh"}} }, true},
		{"via by id", "program = \"zsh\"\nvia = \"curl\"", func(c *Connection) { c.Parents = []Program{{ID: "zsh"}} }, true},
		{"via with another tool", "program = \"/bin/zsh\"\nvia = \"/usr/bin/wget\"", func(c *Connection) { c.Parents = []Program{{Path: "/bin/zsh"}} }, false},
		{"via with another parent", "program = \"/bin/bash\"\nvia = \"/usr/bin/curl\"", func(c *Connection) { c.Parents = []Program{{Path: "/bin/zsh"}} }, false},
		{"via without parents", "program = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"", nil, false},
		{"via finds the parent anywhere in the chain", "program = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"", func(c *Connection) { c.Parents = []Program{{Path: "/bin/sh"}, {Path: "/bin/zsh"}} }, true},
		{"via with group", "group = \"system\"\nvia = \"/usr/bin/curl\"", func(c *Connection) { c.Parents = []Program{{Path: "/bin/zsh", Groups: []string{GroupSystem}}} }, true},

		// identity
		{"identity signer", "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"", nil, true},
		{"identity signer other", "program = \"/usr/bin/curl\"\nidentity = \"signer:Someone Else\"", nil, false},
		{"identity signer on an unsigned program", "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"", func(c *Connection) { c.Program.Signature = SignatureNone }, false},
		{"identity hash", "program = \"/usr/bin/curl\"\nidentity = \"sha256:" + strings.Repeat("ab", 32) + "\"", nil, true},
		{"identity hash ignores case", "program = \"/usr/bin/curl\"\nidentity = \"sha256:" + strings.Repeat("AB", 32) + "\"", nil, true},
		{"a deny pinned to a hash matches a changed file", "program = \"/usr/bin/curl\"\nidentity = \"sha256:" + strings.Repeat("cd", 32) + "\"", nil, true},
		{"a deny pinned to a hash matches when the hash is not known", "program = \"/usr/bin/curl\"\nidentity = \"sha256:" + strings.Repeat("ab", 32) + "\"", func(c *Connection) { c.Program.Hash = "" }, true},
		{"identity with children checks the parent", "program = \"/bin/zsh\"\nchildren = true\nidentity = \"signer:Shell Corp\"", func(c *Connection) {
			c.Parents = []Program{{Path: "/bin/zsh", Signature: SignatureValid, Signer: "Shell Corp"}}
		}, true},
		{"identity with children fails on the parent", "program = \"/bin/zsh\"\nchildren = true\nidentity = \"signer:Shell Corp\"", func(c *Connection) {
			c.Parents = []Program{{Path: "/bin/zsh", Signature: SignatureValid, Signer: "Other"}}
		}, false},

		// signed any-program rules
		{"signed", `signed = true`, nil, true},
		{"signed against an unsigned program", `signed = true`, func(c *Connection) { c.Program.Signature = SignatureNone }, false},

		// groups
		{"group system", `group = "system"`, func(c *Connection) { c.Program.Groups = []string{GroupSystem} }, true},
		{"group system against none", `group = "system"`, nil, false},
		{"group simulators", `group = "simulators"`, func(c *Connection) { c.Program.Groups = []string{GroupSystem, GroupSimulators} }, true},
		{"group is not inherited from parents", `group = "system"`, func(c *Connection) { c.Parents = []Program{{Groups: []string{GroupSystem}}} }, false},

		// owner
		{"owner me", `owner = "me"`, nil, true},
		{"owner me against system", `owner = "me"`, func(c *Connection) { c.Account = AccountSystem }, false},
		{"owner system", `owner = "system"`, func(c *Connection) { c.Account = AccountSystem }, true},
		{"owner system against me", `owner = "system"`, nil, false},
		{"owner anyone matches other", ``, func(c *Connection) { c.Account = AccountOther }, true},
		{"owner me against other", `owner = "me"`, func(c *Connection) { c.Account = AccountOther }, false},

		// account
		{"account", `account = "1000"`, func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1000, 1000, true }, true},
		{"account as a number", `account = 1000`, func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1000, 1000, true }, true},
		{"account other", `account = "1000"`, func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1001, 1001, true }, false},
		{"account root", `account = "0"`, func(c *Connection) { c.UIDKnown = true }, true},
		{"account root against another", `account = "0"`, func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1000, 1000, true }, false},

		// hosts: domain
		{"domain apex matches itself", `host = "example.com"`, func(c *Connection) { c.Host = "example.com" }, true},
		{"domain matches a subdomain", `host = "example.com"`, nil, true},
		{"domain matches a deep subdomain", `host = "example.com"`, func(c *Connection) { c.Host = "x.y.example.com" }, true},
		{"domain is not a suffix match", `host = "example.com"`, func(c *Connection) { c.Host = "badexample.com" }, false},
		{"domain other", `host = "example.org"`, nil, false},
		{"domain ignores case", `host = "EXAMPLE.com"`, func(c *Connection) { c.Host = "A.Example.COM" }, true},
		{"domain ignores a trailing dot", `host = "example.com"`, func(c *Connection) { c.Host = "a.example.com." }, true},
		{"domain against no name", `host = "example.com"`, func(c *Connection) { c.Host, c.NoHost = "", true }, false},
		{"strict subdomains match", `host = "*.example.com"`, nil, true},
		{"strict subdomains skip the apex", `host = "*.example.com"`, func(c *Connection) { c.Host = "example.com" }, false},
		{"strict subdomains match deep names", `host = "*.example.com"`, func(c *Connection) { c.Host = "x.y.example.com" }, true},
		{"host wildcard", `host = "*"`, nil, true},
		{"host wildcard with an unknown name", `host = "*"`, func(c *Connection) { c.Host = "" }, true},

		// hosts: exact
		{"exact matches", "host = \"a.example.com\"\nmatch = \"exact\"", nil, true},
		{"exact skips subdomains", "host = \"example.com\"\nmatch = \"exact\"", nil, false},
		{"exact skips parents", "host = \"b.a.example.com\"\nmatch = \"exact\"", nil, false},

		// hosts: glob
		{"glob matches", "host = \"*.example.*\"\nmatch = \"glob\"", nil, true},
		{"glob question mark", "host = \"?.example.com\"\nmatch = \"glob\"", nil, true},
		{"glob other", "host = \"b*.example.com\"\nmatch = \"glob\"", nil, false},
		{"glob ignores case", "host = \"A*.EXAMPLE.com\"\nmatch = \"glob\"", nil, true},

		// hosts: regex (RE2, anchored, case blind)
		{"regex matches", "host = \"[a-c]\\\\.example\\\\.com\"\nmatch = \"regex\"", nil, true},
		{"regex is anchored at the start", "host = \"example\\\\.com\"\nmatch = \"regex\"", nil, false},
		{"regex is anchored at the end", "host = \"a\\\\.example\"\nmatch = \"regex\"", nil, false},
		{"regex ignores case", "host = \"A\\\\.EXAMPLE\\\\.COM\"\nmatch = \"regex\"", nil, true},
		{"regex alternation is anchored as a whole", "host = \"a\\\\.example\\\\.com|zzz\"\nmatch = \"regex\"", func(c *Connection) { c.Host = "a.example.com.evil.org" }, false},

		// ip
		{"ip matches", `ip = "203.0.113.7"`, nil, true},
		{"ip other", `ip = "203.0.113.8"`, nil, false},
		{"ip matches a mapped address", `ip = "203.0.113.7"`, func(c *Connection) { c.IP = netip.MustParseAddr("::ffff:203.0.113.7") }, true},
		{"cidr inside", `ip = "203.0.113.0/24"`, nil, true},
		{"cidr outside", `ip = "203.0.114.0/24"`, nil, false},
		{"cidr first", `ip = "203.0.113.0/24"`, func(c *Connection) { c.IP = netip.MustParseAddr("203.0.113.0") }, true},
		{"cidr last", `ip = "203.0.113.0/24"`, func(c *Connection) { c.IP = netip.MustParseAddr("203.0.113.255") }, true},
		{"cidr just after", `ip = "203.0.113.0/24"`, func(c *Connection) { c.IP = netip.MustParseAddr("203.0.114.0") }, false},
		{"range inside", `ip = "203.0.113.1-203.0.113.9"`, nil, true},
		{"range first", `ip = "203.0.113.7-203.0.113.9"`, nil, true},
		{"range last", `ip = "203.0.113.1-203.0.113.7"`, nil, true},
		{"range outside", `ip = "203.0.113.8-203.0.113.9"`, nil, false},
		{"ipv6 cidr", `ip = "2001:db8::/32"`, func(c *Connection) { c.IP = netip.MustParseAddr("2001:db8:1::5") }, true},
		{"ipv6 cidr outside", `ip = "2001:db8::/32"`, func(c *Connection) { c.IP = netip.MustParseAddr("2001:db9::5") }, false},
		{"ip matches an address with a zone", `ip = "fe80::1"`, func(c *Connection) { c.IP = netip.MustParseAddr("fe80::1%eth0") }, true},
		{"cidr matches an address with a zone", `ip = "fe80::/10"`, func(c *Connection) { c.IP = netip.MustParseAddr("fe80::1%en0") }, true},
		{"range matches an address with a zone", `ip = "fe80::1-fe80::9"`, func(c *Connection) { c.IP = netip.MustParseAddr("fe80::5%en0") }, true},
		{"ipv4 rule against an ipv6 address", `ip = "0.0.0.0/0"`, func(c *Connection) { c.IP = netip.MustParseAddr("2001:db8::1") }, false},
		{"ipv6 rule against an ipv4 address", `ip = "::/0"`, nil, false},

		// net classes
		{"net local where the platform says local", `net = "local"`, func(c *Connection) { c.Locality = LocalityLocal }, true},
		{"net local not where the platform says remote", `net = "local"`, func(c *Connection) { c.IP = netip.MustParseAddr("10.20.0.5"); c.Locality = LocalityRemote }, false},
		{"net broadcast", `net = "broadcast"`, func(c *Connection) { c.IP = netip.MustParseAddr("255.255.255.255") }, true},
		{"net broadcast not unicast", `net = "broadcast"`, nil, false},
		{"net multicast", `net = "multicast"`, func(c *Connection) { c.IP = netip.MustParseAddr("224.0.0.1") }, true},
		{"net multicast ipv6", `net = "multicast"`, func(c *Connection) { c.IP = netip.MustParseAddr("ff02::1") }, true},
		{"net multicast not unicast", `net = "multicast"`, nil, false},
		{"net bonjour", `net = "bonjour"`, func(c *Connection) { c.IP = netip.MustParseAddr("224.0.0.251") }, true},
		{"net bonjour ipv6", `net = "bonjour"`, func(c *Connection) { c.IP = netip.MustParseAddr("ff02::fb") }, true},
		{"net bonjour not other multicast", `net = "bonjour"`, func(c *Connection) { c.IP = netip.MustParseAddr("224.0.0.1") }, false},
		{"net dns", `net = "dns"`, func(c *Connection) { c.DNS = true }, true},
		{"net dns not other", `net = "dns"`, nil, false},

		// ports
		{"port matches", `port = 443`, nil, true},
		{"port other", `port = 80`, nil, false},
		{"port range inside", `port = "400-500"`, nil, true},
		{"port range low edge", `port = "443-500"`, nil, true},
		{"port range high edge", `port = "400-443"`, nil, true},
		{"port range outside", `port = "444-500"`, nil, false},
		{"port against a protocol with no ports", `port = 443`, func(c *Connection) { c.Port, c.Protocol = 0, ProtocolICMP }, false},
		{"port any matches an unknown port", `port = "any"`, func(c *Connection) { c.Port = 0 }, true},
		{"port 65535", `port = 65535`, func(c *Connection) { c.Port = 65535 }, true},

		// protocol
		{"protocol tcp", `protocol = "tcp"`, nil, true},
		{"protocol tcp against udp", `protocol = "tcp"`, func(c *Connection) { c.Protocol = ProtocolUDP }, false},
		{"protocol udp", `protocol = "udp"`, func(c *Connection) { c.Protocol = ProtocolUDP }, true},
		{"protocol icmp", `protocol = "icmp"`, func(c *Connection) { c.Protocol = ProtocolICMP }, true},
		{"protocol icmp covers icmpv6", `protocol = "icmp"`, func(c *Connection) { c.Protocol = ProtocolICMPv6 }, true},
		{"protocol number", `protocol = 47`, func(c *Connection) { c.Protocol = 47 }, true},
		{"protocol number other", `protocol = 47`, nil, false},
		{"protocol number 58 does not cover icmp", `protocol = 58`, func(c *Connection) { c.Protocol = ProtocolICMP }, false},
		{"protocol zero is a protocol", `protocol = 0`, func(c *Connection) { c.Protocol = 0 }, true},
		{"protocol any", `protocol = "any"`, func(c *Connection) { c.Protocol = 99 }, true},

		// everything together
		{"all attributes", "program = \"/usr/bin/curl\"\ndirection = \"out\"\nowner = \"me\"\nhost = \"example.com\"\nport = 443\nprotocol = \"tcp\"", nil, true},
		{"all but one fails", "program = \"/usr/bin/curl\"\ndirection = \"out\"\nowner = \"me\"\nhost = \"example.com\"\nport = 444\nprotocol = \"tcp\"", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcherFor(t, ruleDoc(tc.rule+"\naction = \"deny\""))
			c := baseConn()
			if tc.change != nil {
				tc.change(&c)
			}
			d := m.Match(Query{}, c)
			if d.Matched != tc.want {
				t.Fatalf("Matched = %v, want %v (decision %+v)", d.Matched, tc.want, d)
			}
			if tc.want && (d.Verdict != ActionDeny || d.Number != 1 || d.Rule.Action != ActionDeny) {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

func TestMatchProfile(t *testing.T) {
	src := ruleDoc("action = \"deny\"\nprofile = \"public-wifi\"") + ruleDoc("action = \"allow\"\nprofile = \"office\"\nhost = \"example.com\"")
	m := matcherFor(t, src)
	c := baseConn()
	if d := m.Match(Query{Profile: "public-wifi"}, c); !d.Matched || d.Number != 1 {
		t.Errorf("public-wifi: %+v", d)
	}
	if d := m.Match(Query{Profile: "office"}, c); !d.Matched || d.Number != 2 {
		t.Errorf("office: %+v", d)
	}
	if d := m.Match(Query{}, c); d.Matched {
		t.Errorf("no profile active: %+v", d)
	}
	if d := m.Match(Query{Profile: "home"}, c); d.Matched {
		t.Errorf("another profile: %+v", d)
	}
	// A rule without a profile always applies.
	always := matcherFor(t, ruleDoc(`action = "deny"`))
	if d := always.Match(Query{Profile: "home"}, c); !d.Matched {
		t.Errorf("rule without a profile: %+v", d)
	}
}

func TestMatchSkipsDisabledRules(t *testing.T) {
	m := matcherFor(t, ruleDoc("action = \"deny\"\nenabled = false"))
	if d := m.Match(Query{}, baseConn()); d.Matched {
		t.Fatalf("a disabled rule matched: %+v", d)
	}
}

func TestMatchInactiveCallback(t *testing.T) {
	m := matcherFor(t, ruleDoc(`action = "deny"`)+ruleDoc(`action = "allow"`))
	var seen []RuleRef
	q := Query{Inactive: func(r RuleRef) bool {
		seen = append(seen, r)
		return r.Number == 1
	}}
	d := m.Match(q, baseConn())
	if !d.Matched || d.Number != 2 || d.Verdict != ActionAllow {
		t.Fatalf("decision = %+v", d)
	}
	if len(seen) == 0 || seen[0].Rule.Action == ActionNone || seen[0].Origin != OriginLocal {
		t.Fatalf("callback saw %+v", seen)
	}
}

// A subnet broadcast (192.168.1.255) depends on the network the machine is
// on, so the platform says it; only the limited broadcast is known to the engine.
func TestMatchBroadcastComesFromThePlatform(t *testing.T) {
	m := matcherFor(t, ruleDoc("action = \"deny\"\nnet = \"broadcast\""))
	c := baseConn()
	c.IP = netip.MustParseAddr("192.168.1.255")
	if d := m.Match(Query{}, c); d.Matched {
		t.Fatalf("matched a subnet broadcast the platform did not mark: %+v", d)
	}
	c.Broadcast = true
	if d := m.Match(Query{}, c); !d.Matched {
		t.Fatal("did not match a subnet broadcast the platform marked")
	}
	c = baseConn()
	c.IP = netip.MustParseAddr("255.255.255.255")
	if d := m.Match(Query{}, c); !d.Matched {
		t.Fatal("did not match the limited broadcast")
	}
	c = baseConn()
	c.Broadcast = true
	c.IP = netip.Addr{}
	if d := m.Match(Query{}, c); !d.Matched {
		t.Fatal("did not match a marked broadcast with no address")
	}
}

// Which networks the machine is on only the platform knows: a private address
// may be reached through a tunnel, and a network may use public addresses.
// When the platform does not say, net = "local" fails closed for any address:
// an allow does not match, and a deny or an ask matches and decides as deny.
// A network may use public addresses, so a global IPv6 address of a host on
// the LAN is held back too.
func TestMatchLocalNetworkComesFromThePlatform(t *testing.T) {
	private, public := netip.MustParseAddr("10.20.0.5"), netip.MustParseAddr("203.0.113.7")
	global6 := netip.MustParseAddr("2001:db8::7")
	for _, tc := range []struct {
		action   string
		locality Locality
		ip       netip.Addr
		want     bool
		verdict  Action
	}{
		{"allow", LocalityUnknown, private, false, ActionNone},
		{"allow", LocalityUnknown, public, false, ActionNone},
		{"allow", LocalityUnknown, global6, false, ActionNone},
		{"allow", LocalityLocal, private, true, ActionAllow},
		{"allow", LocalityLocal, public, true, ActionAllow},
		{"allow", LocalityRemote, private, false, ActionNone},
		{"deny", LocalityUnknown, private, true, ActionDeny},
		{"deny", LocalityUnknown, public, true, ActionDeny},
		{"deny", LocalityUnknown, global6, true, ActionDeny},
		{"deny", LocalityUnknown, netip.Addr{}, true, ActionDeny},
		{"deny", LocalityLocal, public, true, ActionDeny},
		{"deny", LocalityRemote, private, false, ActionNone},
		{"ask", LocalityUnknown, private, true, ActionDeny},
		{"ask", LocalityUnknown, public, true, ActionDeny},
		{"ask", LocalityUnknown, global6, true, ActionDeny},
		{"ask", LocalityLocal, private, true, ActionAsk},
		{"ask", LocalityRemote, private, false, ActionNone},
	} {
		m := matcherFor(t, ruleDoc("action = \""+tc.action+"\"\nnet = \"local\""))
		c := baseConn()
		c.IP, c.Locality = tc.ip, tc.locality
		d := m.Match(Query{}, c)
		if d.Matched != tc.want || d.Verdict != tc.verdict || d.Unknown != (tc.want && tc.locality == LocalityUnknown) {
			t.Errorf("%s, locality %d, %v: %+v, want matched %v verdict %v", tc.action, tc.locality, tc.ip, d, tc.want, tc.verdict)
		}
	}
}

// Only the first 64 parents are read. A program that hides behind a longer
// chain must not escape a children or via rule that holds something back.
func TestMatchLongParentChainFailsClosed(t *testing.T) {
	chain := func(n int, last Program) []Program {
		parents := make([]Program, n)
		for i := range parents {
			parents[i] = Program{Path: "/bin/sh"}
		}
		parents[n-1] = last
		return parents
	}
	evil := Program{Path: "/opt/Evil.app/evil"}
	cases := []struct {
		name    string
		rule    string
		parents []Program
		want    bool
	}{
		{"children deny, evil at 64", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"deny\"", chain(64, evil), true},
		{"children deny, evil at 65", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"deny\"", chain(65, evil), true},
		{"children deny, 64 shells only", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"deny\"", chain(64, Program{Path: "/bin/sh"}), false},
		{"children ask, chain over the cap", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"ask\"", chain(65, Program{Path: "/bin/sh"}), true},
		{"children allow, chain over the cap", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"allow\"", chain(65, evil), false},
		{"children hide, chain over the cap", "program = \"/opt/Evil.app/evil\"\nchildren = true\naction = \"hide\"", chain(65, evil), false},
		{"children deny without children", "program = \"/opt/Evil.app/evil\"\naction = \"deny\"", chain(65, evil), false},
		{"via deny, tool matches, chain over the cap", "program = \"/opt/Evil.app/evil\"\nvia = \"/usr/bin/curl\"\naction = \"deny\"", chain(65, Program{Path: "/bin/sh"}), true},
		{"via deny, another tool, chain over the cap", "program = \"/opt/Evil.app/evil\"\nvia = \"/usr/bin/wget\"\naction = \"deny\"", chain(65, Program{Path: "/bin/sh"}), false},
		{"via group deny, chain over the cap", "group = \"system\"\nvia = \"/usr/bin/curl\"\naction = \"deny\"", chain(65, Program{Path: "/bin/sh"}), true},
		{"via allow, chain over the cap", "program = \"/opt/Evil.app/evil\"\nvia = \"/usr/bin/curl\"\naction = \"allow\"", chain(65, evil), false},
		{"via deny, chain within the cap, no such parent", "program = \"/opt/Evil.app/evil\"\nvia = \"/usr/bin/curl\"\naction = \"deny\"", chain(64, Program{Path: "/bin/sh"}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcherFor(t, ruleDoc(tc.rule))
			c := baseConn()
			c.Parents = tc.parents
			if d := m.Match(Query{}, c); d.Matched != tc.want {
				t.Fatalf("Matched = %v, want %v (%+v)", d.Matched, tc.want, d)
			}
		})
	}
}

// A fact of the program that the platform does not know (its path, its
// identifier, its hash, its signature, its parents) must never make a rule
// that names a program less strict than for the true program. Each row names
// one rule kind and three connections: one whose known facts the rule matches,
// one whose known facts it does not match, and one where the fact the rule
// reads is not known. A known match matches every action and a known miss
// none. An unknown fact matches deny, ask and notify, and never allow or hide:
// a mark that draws attention is kept, one that hides a connection is not.
func TestMatchUnknownProgramFactOnlyTightens(t *testing.T) {
	const curlHash = "sha256:abababababababababababababababababababababababababababababababab"
	parents := func(known bool, ps ...Program) func(*Connection) {
		return func(c *Connection) { c.Parents, c.ParentsKnown = ps, known }
	}
	cases := []struct {
		name                  string
		rule                  string // the body without its action
		match, other, unknown func(*Connection)
	}{
		{
			name:    "path",
			rule:    `program = "/opt/x"`,
			match:   func(c *Connection) { c.Program.Path = "/opt/x" },
			other:   func(c *Connection) {},
			unknown: func(c *Connection) { c.Program.Path = "" },
		},
		{
			name:    "path, program unknown as a whole",
			rule:    `program = "/opt/x"`,
			match:   func(c *Connection) { c.Program = Program{Path: "/opt/x"} },
			other:   func(c *Connection) { c.Program = Program{Path: "/opt/y"} },
			unknown: func(c *Connection) { c.Program = Program{} },
		},
		{
			name:    "windows path",
			rule:    `program = 'C:\Tools\x.exe'`,
			match:   func(c *Connection) { c.Program.Path = `c:\tools\X.EXE` },
			other:   func(c *Connection) { c.Program.Path = `C:\Tools\y.exe` },
			unknown: func(c *Connection) { c.Program.Path = "" },
		},
		{
			name:    "identifier",
			rule:    `program = "x"`,
			match:   func(c *Connection) { c.Program.ID = "x" },
			other:   func(c *Connection) {},
			unknown: func(c *Connection) { c.Program.ID = "" },
		},
		{
			name:    "identifier, the program has none",
			rule:    `program = "x"`,
			match:   func(c *Connection) { c.Program.ID = "x" },
			other:   func(c *Connection) { c.Program.ID, c.Program.NoID = "", true },
			unknown: func(c *Connection) { c.Program.ID = "" },
		},
		{
			name:    "group",
			rule:    `group = "system"`,
			match:   func(c *Connection) { c.Program.Groups = []string{GroupSystem} },
			other:   func(c *Connection) {},
			unknown: func(c *Connection) { c.Program = Program{} },
		},
		{
			name:    "signed",
			rule:    `signed = true`,
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Signature = SignatureNone },
			unknown: func(c *Connection) { c.Program.Signature = SignatureUnknown },
		},
		{
			name:    "signed, program unknown as a whole",
			rule:    `signed = true`,
			match:   func(c *Connection) { c.Program = Program{Path: "/opt/x", Signature: SignatureValid} },
			other:   func(c *Connection) { c.Program = Program{Path: "/opt/x", Signature: SignatureNone} },
			unknown: func(c *Connection) { c.Program = Program{} },
		},
		{
			name:    "signed, a signature state out of range",
			rule:    `signed = true`,
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Signature = SignatureNone },
			unknown: func(c *Connection) { c.Program.Signature = SignatureValid + 1 },
		},
		{
			name:    "signer pin",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Signer = "Other" },
			unknown: func(c *Connection) { c.Program.Signature = SignatureUnknown },
		},
		{
			name:    "signer pin, unsigned is known",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Signature, c.Program.Signer = SignatureNone, "" },
			unknown: func(c *Connection) { c.Program.Signer = "" },
		},
		{
			name:    "signer pin, another path",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Path, c.Program.Signature = "/usr/bin/wget", SignatureUnknown },
			unknown: func(c *Connection) { c.Program.Path, c.Program.Signature = "", SignatureUnknown },
		},
		{
			name:    "signer pin, a signature state out of range",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"signer:Example Corp (ABCDE12345)\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Signer = "Other" },
			unknown: func(c *Connection) { c.Program.Signature = SignatureValid + 1 },
		},
		{
			name:    "hash pin",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"" + curlHash + "\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Path = "/usr/bin/wget" },
			unknown: func(c *Connection) { c.Program.Hash = "" },
		},
		{
			name:    "hash pin, another path",
			rule:    "program = \"/usr/bin/curl\"\nidentity = \"" + curlHash + "\"",
			match:   func(c *Connection) {},
			other:   func(c *Connection) { c.Program.Path, c.Program.Hash = "/usr/bin/wget", "" },
			unknown: func(c *Connection) { c.Program.Path, c.Program.Hash = "", "" },
		},
		{
			name:    "children, parents not known",
			rule:    "program = \"/opt/x\"\nchildren = true",
			match:   parents(true, Program{Path: "/bin/sh"}, Program{Path: "/opt/x"}),
			other:   parents(true, Program{Path: "/bin/sh"}),
			unknown: parents(false, Program{Path: "/bin/sh"}),
		},
		{
			name:    "children, a parent not known",
			rule:    "program = \"/opt/x\"\nchildren = true",
			match:   parents(true, Program{Path: "/opt/x"}),
			other:   parents(true, Program{Path: "/bin/sh"}),
			unknown: parents(true, Program{Path: "/bin/sh"}, Program{}),
		},
		{
			name:    "children, a parent with no identifier",
			rule:    "program = \"x\"\nchildren = true",
			match:   parents(true, Program{Path: "/opt/x", ID: "x"}),
			other:   parents(true, Program{Path: "/bin/sh", NoID: true}),
			unknown: parents(true, Program{Path: "/bin/sh"}),
		},
		{
			name:    "children, hash of a parent not known",
			rule:    "program = \"/opt/x\"\nchildren = true\nidentity = \"" + curlHash + "\"",
			match:   parents(true, Program{Path: "/opt/x", Hash: strings.Repeat("ab", 32)}),
			other:   parents(true, Program{Path: "/opt/y", Hash: strings.Repeat("ab", 32)}),
			unknown: parents(true, Program{Path: "/opt/x"}),
		},
		{
			name:    "via, parents not known",
			rule:    "program = \"/opt/x\"\nvia = \"/usr/bin/curl\"",
			match:   parents(true, Program{Path: "/opt/x"}),
			other:   parents(true, Program{Path: "/bin/sh"}),
			unknown: parents(false),
		},
		{
			name:    "via, a parent not known",
			rule:    "program = \"x\"\nvia = \"/usr/bin/curl\"",
			match:   parents(true, Program{ID: "x"}),
			other:   parents(true, Program{ID: "sh"}),
			unknown: parents(true, Program{Path: "/bin/sh"}),
		},
		{
			name:    "via, a parent with no identifier",
			rule:    "program = \"x\"\nvia = \"/usr/bin/curl\"",
			match:   parents(true, Program{ID: "x"}),
			other:   parents(true, Program{Path: "/bin/sh", NoID: true}),
			unknown: parents(true, Program{Path: "/bin/sh"}),
		},
		{
			name:    "via an identifier, the tool has none",
			rule:    "program = \"/opt/x\"\nvia = \"curl\"",
			match:   parents(true, Program{Path: "/opt/x"}),
			other:   func(c *Connection) { c.Program.ID, c.Program.NoID, c.Parents = "", true, []Program{{Path: "/opt/x"}} },
			unknown: func(c *Connection) { c.Program.ID, c.Parents = "", []Program{{Path: "/opt/x"}} },
		},
		{
			name: "via, the tool not known",
			rule: "program = \"/opt/x\"\nvia = \"/usr/bin/wget\"",
			match: func(c *Connection) {
				c.Program.Path, c.Parents = "/usr/bin/wget", []Program{{Path: "/opt/x"}}
			},
			other: func(c *Connection) { c.Parents = []Program{{Path: "/opt/x"}} },
			unknown: func(c *Connection) {
				c.Program.Path, c.Parents = "", []Program{{Path: "/opt/x"}}
			},
		},
		{
			name:    "via a group, a parent not known",
			rule:    "group = \"system\"\nvia = \"/usr/bin/curl\"",
			match:   parents(true, Program{Path: "/bin/zsh", Groups: []string{GroupSystem}}),
			other:   parents(true, Program{Path: "/bin/zsh"}),
			unknown: parents(true, Program{}),
		},
	}
	type state struct {
		name   string
		change func(*Connection)
		want   map[string]bool
	}
	all := map[string]bool{"allow": true, "deny": true, "ask": true, "hide": true, "notify": true}
	none := map[string]bool{}
	failsClosed := map[string]bool{"deny": true, "ask": true, "notify": true}
	for _, tc := range cases {
		for _, s := range []state{{"known match", tc.match, all}, {"known miss", tc.other, none}, {"unknown", tc.unknown, failsClosed}} {
			for _, action := range []string{"allow", "deny", "ask", "hide", "notify"} {
				t.Run(tc.name+"/"+s.name+"/"+action, func(t *testing.T) {
					m := matcherFor(t, ruleDoc(tc.rule+"\naction = \""+action+"\""))
					c := baseConn()
					s.change(&c)
					d := m.Match(Query{}, c)
					if got := d.Matched || d.Hide || d.Notify; got != s.want[action] {
						t.Fatalf("matched = %v, want %v (%+v)", got, s.want[action], d)
					}
					// A rule that matched only because the fact is not known
					// decides as deny, and the decision says so.
					if blind := s.name == "unknown"; d.Matched && (d.Unknown != blind || blind && d.Verdict != ActionDeny) {
						t.Fatalf("decision = %+v, want a deny marked unknown: %v", d, blind)
					}
				})
			}
		}
	}
}

// A rule that names no program reads no fact of the program, so a program
// that is not known matches it as before, allow included.
func TestMatchUnknownProgramLeavesAnyProgramRules(t *testing.T) {
	for _, body := range []string{``, `program = "*"`, `host = "a.example.com"`} {
		for _, action := range []string{"allow", "deny", "ask"} {
			m := matcherFor(t, ruleDoc(body+"\naction = \""+action+"\""))
			c := baseConn()
			c.Program, c.Parents, c.ParentsKnown = Program{}, nil, false
			if d := m.Match(Query{}, c); !d.Matched || d.Verdict.String() != action {
				t.Errorf("%q, %s: decision %+v", body, action, d)
			}
		}
	}
}

// Set-ups where a program that cannot be named would get a looser verdict
// than the true program: through no rule at all, or through an ask that names
// another program and is more specific than the deny. Each runs as the
// person's own rules and as managed rules.
func TestMatchUnknownProgramKeepsItsDeny(t *testing.T) {
	x := Program{Path: "/usr/bin/x", ID: "x", Signature: SignatureNone}
	other := Program{Path: "/usr/bin/y", ID: "y", Signature: SignatureNone}
	denyX := "mode = \"silent-allow\"\n" + ruleDoc("program = \"/usr/bin/x\"\naction = \"deny\"")
	allowAnyDenyX := "mode = \"silent-deny\"\n" + rulesFile("program = \"*\"\nhost = \"h.example\"\naction = \"allow\"", "program = \"/usr/bin/x\"\nhost = \"h.example\"\naction = \"deny\"")
	denyAnyAskY := rulesFile("host = \"h.example\"\naction = \"deny\"", "program = \"/usr/bin/y\"\nhost = \"h.example\"\naction = \"ask\"")
	askY := "mode = \"silent-deny\"\n" + ruleDoc("program = \"/usr/bin/y\"\naction = \"ask\"")
	denyIDx := "mode = \"silent-allow\"\n" + ruleDoc("program = \"x\"\naction = \"deny\"")
	cases := []struct {
		name    string
		file    string
		program Program
		want    Action // ActionNone: no rule decides and the mode does
	}{
		{"silent-allow, deny x: x", denyX, x, ActionDeny},
		{"silent-allow, deny x: unknown", denyX, Program{}, ActionDeny},
		{"silent-allow, deny x: another program", denyX, other, ActionNone},
		{"silent-deny, allow any to h, deny x to h: x", allowAnyDenyX, x, ActionDeny},
		{"silent-deny, allow any to h, deny x to h: unknown", allowAnyDenyX, Program{}, ActionDeny},
		{"silent-deny, allow any to h, deny x to h: another program", allowAnyDenyX, other, ActionAllow},
		{"deny any to h, ask y to h: x", denyAnyAskY, x, ActionDeny},
		{"deny any to h, ask y to h: unknown", denyAnyAskY, Program{}, ActionDeny},
		{"deny any to h, ask y to h: y", denyAnyAskY, other, ActionAsk},
		{"silent-deny, ask y: x", askY, x, ActionNone},
		{"silent-deny, ask y: unknown", askY, Program{}, ActionDeny},
		{"silent-deny, ask y: y", askY, other, ActionAsk},
		{"silent-allow, deny identifier x: x", denyIDx, x, ActionDeny},
		{"silent-allow, deny identifier x: a program known to have no identifier", denyIDx, Program{Path: "/usr/bin/z", NoID: true}, ActionNone},
		{"silent-allow, deny identifier x: a program whose identifier is not known", denyIDx, Program{Path: "/usr/bin/z"}, ActionDeny},
	}
	for _, origin := range []Origin{OriginLocal, OriginManaged} {
		for _, tc := range cases {
			t.Run(origin.String()+"/"+tc.name, func(t *testing.T) {
				set, err := ParseAs([]byte(tc.file), origin)
				if err != nil {
					t.Fatalf("ParseAs: %v", err)
				}
				m, err := NewMatcher(set)
				if err != nil {
					t.Fatalf("NewMatcher: %v", err)
				}
				c := baseConn()
				c.Program, c.Host = tc.program, "h.example"
				d := m.Match(Query{}, c)
				if d.Matched != (tc.want != ActionNone) || d.Verdict != tc.want || (d.Matched && d.Origin != origin) {
					t.Fatalf("decision = %+v, want verdict %v from %v", d, tc.want, origin)
				}
			})
		}
	}
}

// The decision says when the rule that decided matched only because a fact of
// the program was not known, so a log line or a notice does not name another
// program as if it had connected.
func TestMatchDecisionSaysAFactWasNotKnown(t *testing.T) {
	x := Program{Path: "/usr/bin/x", ID: "x", Signature: SignatureNone}
	cases := []struct {
		name        string
		rule        string
		program     Program
		wantVerdict Action
		wantUnknown bool
	}{
		{"deny x: x", "program = \"/usr/bin/x\"\naction = \"deny\"", x, ActionDeny, false},
		{"deny x: unknown", "program = \"/usr/bin/x\"\naction = \"deny\"", Program{}, ActionDeny, true},
		{"ask x: x", "program = \"/usr/bin/x\"\naction = \"ask\"", x, ActionAsk, false},
		{"ask x: unknown", "program = \"/usr/bin/x\"\naction = \"ask\"", Program{}, ActionDeny, true},
		{"deny any program: unknown", `action = "deny"`, Program{}, ActionDeny, false},
		{"ask any program: unknown", `action = "ask"`, Program{}, ActionAsk, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseConn()
			c.Program = tc.program
			d := matcherFor(t, ruleDoc(tc.rule)).Match(Query{}, c)
			if !d.Matched || d.Verdict != tc.wantVerdict || d.Unknown != tc.wantUnknown || d.Number != 1 {
				t.Fatalf("decision = %+v, want rule 1, %v, unknown %v", d, tc.wantVerdict, tc.wantUnknown)
			}
		})
	}
}

// A small world of programs, so that random rules and connections meet often.
var (
	worldPaths   = []string{"/usr/bin/x", "/usr/bin/y", "/bin/sh"}
	worldIDs     = []string{"x", "y", "sh"}
	worldSigners = []string{"A", "B"}
	worldHashes  = []string{strings.Repeat("ab", 32), strings.Repeat("cd", 32)}
	worldGroups  = []string{GroupSystem, GroupSimulators}
	worldActions = []Action{ActionAllow, ActionDeny, ActionAsk, ActionHide, ActionNotify}
)

func pickOf[T any](r *rand.Rand, xs []T) T { return xs[r.Intn(len(xs))] }

// worldRule is a random valid rule that may read any fact of a program.
func worldRule(r *rand.Rand, origin Origin) Rule {
	rule := Rule{Action: pickOf(r, worldActions), Origin: origin, Priority: r.Intn(5) == 0}
	switch r.Intn(6) {
	case 1:
		rule.Program = pickOf(r, worldPaths)
	case 2:
		rule.Program = pickOf(r, worldIDs)
	case 3:
		rule.Group = pickOf(r, worldGroups)
	case 4:
		rule.Signed = true
	case 5:
		rule.Program = "*"
	}
	named := rule.Program != "" && rule.Program != "*"
	if (named || rule.Group != "") && r.Intn(3) == 0 {
		rule.Via = pickOf(r, append(slices.Clone(worldPaths), worldIDs...))
	}
	if named && rule.Via == "" {
		rule.Children = r.Intn(3) == 0
		switch r.Intn(4) {
		case 0:
			rule.Identity = "signer:" + pickOf(r, worldSigners)
		case 1:
			rule.Identity = "sha256:" + pickOf(r, worldHashes)
		}
	}
	switch r.Intn(4) {
	case 1:
		rule.Host = "h.example"
	case 2:
		rule.Host = "a.h.example"
	case 3:
		rule.Net = NetLocal
	}
	if r.Intn(4) == 0 {
		rule.Owner = pickOf(r, []Owner{OwnerMe, OwnerSystem})
	}
	if rule.Owner == OwnerAnyone && r.Intn(3) == 0 {
		rule.Account = pickOf(r, []string{"1000", "1001"})
	}
	if r.Intn(4) == 0 {
		rule.Direction = pickOf(r, []Direction{DirectionOut, DirectionIn})
	}
	if r.Intn(4) == 0 {
		rule.Port = pickOf(r, []Port{{443, 443}, {80, 80}})
	}
	switch r.Intn(6) {
	case 0:
		rule.Expires = Expiry{Kind: ExpiresAt, End: worldNow.Add(time.Hour)}
	case 1:
		rule.Expires = Expiry{Kind: pickOf(r, []ExpiryKind{ExpiresOnQuit, ExpiresOnLogout, ExpiresOnRestart})}
	}
	return rule
}

// worldNow is the clock of the known world: every rule with an end time is
// still live then.
var worldNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// worldFacts sets the facts of a connection that are not the program, all
// known.
func worldFacts(r *rand.Rand, c *Connection) {
	c.Account = pickOf(r, []Account{AccountOther, AccountMe, AccountSystem})
	c.UID, c.UIDKnown = pickOf(r, []uint32{1000, 1001, 100999}), true
	if c.Login = c.UID; c.UID == 100999 {
		c.Login = 1000 // a subordinate id of 1000
	}
	c.Direction = pickOf(r, []Direction{DirectionOut, DirectionIn})
	c.Port = pickOf(r, []uint16{443, 80})
	c.Locality = pickOf(r, []Locality{LocalityLocal, LocalityRemote})
	c.Host = pickOf(r, []string{"a.h.example", "b.example"})
}

// blankFacts forgets some facts of a connection that are not the program.
func blankFacts(r *rand.Rand, c *Connection) {
	if r.Intn(4) == 0 {
		c.Account = pickOf(r, []Account{AccountUnknown, AccountSystem + 1})
	}
	if r.Intn(4) == 0 {
		c.UIDKnown = false
	}
	if c.UID == 100999 && r.Intn(2) == 0 {
		c.Login, c.LoginUnknown = c.UID, true
	}
	if r.Intn(4) == 0 {
		c.Direction = pickOf(r, []Direction{DirectionAny, DirectionIn + 1})
	}
	if r.Intn(4) == 0 {
		c.Port = 0
	}
	if r.Intn(4) == 0 {
		c.Locality = LocalityUnknown
	}
	if r.Intn(4) == 0 {
		c.Host = ""
	}
}

// worldProgram is a program whose every fact is known.
func worldProgram(r *rand.Rand) Program {
	i := r.Intn(len(worldPaths))
	p := Program{Path: worldPaths[i], Hash: pickOf(r, worldHashes), Signature: SignatureNone, NoID: true}
	if r.Intn(4) != 0 {
		p.ID, p.NoID = worldIDs[i], false
	}
	if r.Intn(2) == 0 {
		p.Signature, p.Signer = SignatureValid, pickOf(r, worldSigners)
	}
	for _, g := range worldGroups {
		if r.Intn(3) == 0 {
			p.Groups = append(p.Groups, g)
		}
	}
	return p
}

// blankProgram forgets some facts of a program, or all of them.
func blankProgram(r *rand.Rand, p *Program) {
	if r.Intn(4) == 0 {
		*p = Program{}
		return
	}
	if r.Intn(3) == 0 {
		p.Path = ""
	}
	if r.Intn(3) == 0 {
		p.ID, p.NoID = "", false
	}
	if r.Intn(3) == 0 {
		p.Hash = ""
	}
	if r.Intn(3) == 0 {
		p.Signer = ""
	}
	if r.Intn(3) == 0 {
		p.Signature = SignatureUnknown
	}
	if p.Path == "" && p.ID == "" {
		p.Groups = nil
	}
}

// laxer reports whether the verdict for a program some of whose facts are not
// known (u) is looser than the verdict for the true program (p). Deny is the
// strictest, then ask, then allow. No rule at all leaves it to the mode, so
// it is looser than any rule that holds back for the true program.
func laxer(u, p Decision) bool {
	switch {
	case !u.Matched:
		return p.Matched && p.Verdict != ActionAllow
	case u.Verdict == ActionAllow:
		return !p.Matched || p.Verdict != ActionAllow
	case u.Verdict == ActionAsk:
		return !p.Matched || p.Verdict == ActionDeny
	}
	return false
}

// For random rules in both tiers and a random connection, the decision when
// some facts are not known is never looser than the decision for the true
// connection: not the verdict, not a hide that was not there, not a notify
// that went missing. The facts that go missing: of the program or of its
// parents, the account, the direction, the port, the host, the locality, the
// clock and the callback for rules that end with an event.
func TestMatchUnknownProgramNeverLooser(t *testing.T) {
	r := rand.New(rand.NewSource(20261221))
	for i := 0; i < 4000; i++ {
		var sets []Set
		for _, origin := range []Origin{OriginManaged, OriginLocal} {
			var s Set
			for j, n := 0, r.Intn(5); j < n; j++ {
				s.Rules = append(s.Rules, worldRule(r, origin))
			}
			sets = append(sets, s)
		}
		m, err := NewMatcher(sets...)
		if err != nil {
			t.Fatalf("NewMatcher (iteration %d): %v\n%+v", i, err, sets)
		}
		known := baseConn()
		known.Program, known.Parents = worldProgram(r), nil
		worldFacts(r, &known)
		for j, n := 0, r.Intn(4); j < n; j++ {
			known.Parents = append(known.Parents, worldProgram(r))
		}
		live := Query{Now: worldNow, Inactive: func(RuleRef) bool { return false }}
		want := m.Match(live, known)
		for k := 0; k < 4; k++ {
			unknown := known
			unknown.Parents = slices.Clone(known.Parents)
			blankFacts(r, &unknown)
			q := live
			if r.Intn(4) == 0 {
				q.Now = time.Time{}
			}
			if r.Intn(4) == 0 {
				q.Inactive = nil
			}
			blankProgram(r, &unknown.Program)
			for j := range unknown.Parents {
				if r.Intn(3) == 0 {
					blankProgram(r, &unknown.Parents[j])
				}
			}
			if r.Intn(3) == 0 {
				unknown.ParentsKnown = false
				unknown.Parents = unknown.Parents[:r.Intn(len(unknown.Parents)+1)]
			}
			got := m.Match(q, unknown)
			if laxer(got, want) || (got.Hide && !want.Hide) || (want.Notify && !got.Notify) {
				t.Fatalf("iteration %d: looser decision when facts are not known\nunknown: %+v (clock %v, callback %v)\n  gets %+v\nknown: %+v\n  gets %+v\nrules: %+v",
					i, unknown, !q.Now.IsZero(), q.Inactive != nil, got, known, want, sets)
			}
		}
	}
}

// time ends by itself; a rule that ends with an event is skipped when the
// caller cannot say whether it has happened.
func TestMatchExpiry(t *testing.T) {
	end := time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)
	m := matcherFor(t, ruleDoc("action = \"allow\"\nexpires = \"2026-12-14T10:05:00Z\""))
	cases := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before the end", end.Add(-time.Second), true},
		{"at the end", end, false},
		{"after the end", end.Add(time.Hour), false},
		{"no clock given", time.Time{}, false},
	}
	for _, tc := range cases {
		if d := m.Match(Query{Now: tc.now}, baseConn()); d.Matched != tc.want {
			t.Errorf("%s: Matched = %v, want %v", tc.name, d.Matched, tc.want)
		}
	}
}

// Without the callback nobody can say that a rule which ends with an event is
// still live. That fails closed both ways: an allow is skipped, a deny or an
// ask still holds the connection back.
// With no clock the end of a rule cannot be shown. That fails closed: an allow
// is skipped, a deny or an ask still holds the connection back. With a clock
// the end counts for every action.
func TestMatchEndTimeWithoutTheClock(t *testing.T) {
	for _, tc := range []struct {
		action  string
		matched bool
	}{{"allow", false}, {"deny", true}, {"ask", true}} {
		m := matcherFor(t, ruleDoc("action = \""+tc.action+"\"\nexpires = \"2026-12-14T10:05:00Z\""))
		if d := m.Match(Query{}, baseConn()); d.Matched != tc.matched {
			t.Errorf("%s with no clock: Matched = %v, want %v (%+v)", tc.action, d.Matched, tc.matched, d)
		}
		past := Query{Now: time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)}
		if d := m.Match(past, baseConn()); d.Matched {
			t.Errorf("%s after its end: matched", tc.action)
		}
		before := Query{Now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)}
		if d := m.Match(before, baseConn()); !d.Matched {
			t.Errorf("%s before its end: did not match", tc.action)
		}
	}
}

// NewMatcher refuses a span, so no matcher holds one. The check is a second
// lock and fails closed the same way.
func TestLifeOfASpanWithoutAStart(t *testing.T) {
	for _, tc := range []struct {
		action Action
		life   fit
	}{{ActionAllow, fitNo}, {ActionHide, fitNo}, {ActionDeny, fitBlind}, {ActionAsk, fitBlind}, {ActionNotify, fitBlind}} {
		c := compiled{ref: RuleRef{Rule: Rule{Action: tc.action, Expires: Expiry{Kind: ExpiresAfter, Span: time.Minute}}}}
		for _, now := range []time.Time{{}, time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)} {
			if got := c.life(&Query{Now: now}); got != tc.life {
				t.Errorf("%v: life = %v, want %v", tc.action, got, tc.life)
			}
		}
	}
}

func TestMatchEventExpiryWithoutTheCallback(t *testing.T) {
	for _, kind := range []string{"quit", "logout", "restart"} {
		for _, tc := range []struct {
			action  string
			matched bool
		}{{"allow", false}, {"deny", true}, {"ask", true}} {
			m := matcherFor(t, ruleDoc("action = \""+tc.action+"\"\nexpires = \""+kind+"\""))
			if d := m.Match(Query{}, baseConn()); d.Matched != tc.matched {
				t.Errorf("%s %s without the callback: Matched = %v, want %v (%+v)", tc.action, kind, d.Matched, tc.matched, d)
			}
		}
	}
}

func TestMatchEventExpiryWithTheCallback(t *testing.T) {
	for _, kind := range []string{"quit", "logout", "restart"} {
		for _, action := range []string{"allow", "deny", "ask"} {
			m := matcherFor(t, ruleDoc("action = \""+action+"\"\nexpires = \""+kind+"\""))
			live := Query{Inactive: func(RuleRef) bool { return false }}
			if d := m.Match(live, baseConn()); !d.Matched {
				t.Errorf("%s %s: the callback said the rule is live and it did not match", action, kind)
			}
			gone := Query{Inactive: func(RuleRef) bool { return true }}
			if d := m.Match(gone, baseConn()); d.Matched {
				t.Errorf("%s %s: the callback said the rule ended and it matched", action, kind)
			}
		}
	}
}

func TestMatchCarriesTheRuleID(t *testing.T) {
	m := matcherFor(t, ruleDoc("action = \"deny\"\nid = \"web-1\""))
	var seen string
	d := m.Match(Query{Inactive: func(r RuleRef) bool { seen = r.Rule.ID; return false }}, baseConn())
	if d.Rule.ID != "web-1" || seen != "web-1" || m.Ordered()[0].Rule.ID != "web-1" {
		t.Fatalf("id lost: decision %q, callback %q", d.Rule.ID, seen)
	}
}

func TestMatchHideAndNotifyDoNotDecide(t *testing.T) {
	src := ruleDoc("action = \"hide\"\nhost = \"example.com\"") +
		ruleDoc("action = \"notify\"\nhost = \"a.example.com\"\nmatch = \"exact\"") +
		ruleDoc("action = \"allow\"\nprogram = \"curl\"")
	m := matcherFor(t, src)
	d := m.Match(Query{}, baseConn())
	if !d.Matched || d.Verdict != ActionAllow || d.Number != 3 || !d.Hide || !d.Notify {
		t.Fatalf("decision = %+v", d)
	}

	only := matcherFor(t, ruleDoc("action = \"hide\"\nhost = \"example.com\""))
	d = only.Match(Query{}, baseConn())
	if d.Matched || !d.Hide || d.Notify {
		t.Fatalf("hide only: %+v", d)
	}

	noHost := baseConn()
	noHost.Host = "other.org"
	if d := m.Match(Query{}, noHost); !d.Matched || d.Hide || d.Notify {
		t.Fatalf("effects leaked to a connection they do not match: %+v", d)
	}
}

func TestMatchNoRules(t *testing.T) {
	m, err := NewMatcher()
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	if d := m.Match(Query{}, baseConn()); d.Matched {
		t.Fatalf("matched with no rules: %+v", d)
	}
	var nilMatcher *Matcher
	if d := nilMatcher.Match(Query{}, baseConn()); d.Matched {
		t.Fatalf("nil matcher matched: %+v", d)
	}
}

func TestNewMatcherRefusesInvalidSets(t *testing.T) {
	_, err := NewMatcher(Set{Rules: []Rule{{}}})
	if err == nil || !contains(err.Error(), "action") {
		t.Fatalf("error = %v", err)
	}
}

// A set holds the rules of one origin, and two sets may not share one.
// Otherwise a rule of the person's own could sit among the managed rules, or
// two sets of one tier would be ranked as one.
func TestNewMatcherRefusesMixedOrigins(t *testing.T) {
	local := Set{Rules: []Rule{{Action: ActionDeny}}}
	managed := Set{Rules: []Rule{{Action: ActionDeny, Origin: OriginManaged}}}
	mixed := Set{Rules: []Rule{{Action: ActionDeny}, {Action: ActionAllow, Origin: OriginManaged}}}
	for name, tc := range map[string]struct {
		sets []Set
		msg  string
	}{
		"rules of two origins in one set": {[]Set{mixed}, "rule 2 has another origin"},
		"two managed sets":                {[]Set{managed, managed}, "two sets have the origin managed"},
		"two local sets":                  {[]Set{local, local}, "two sets have the origin local"},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := NewMatcher(tc.sets...)
			if err == nil || !contains(err.Error(), tc.msg) || m != nil {
				t.Fatalf("NewMatcher = %v, %v; want an error naming %q", m, err, tc.msg)
			}
		})
	}
	if _, err := NewMatcher(managed, local); err != nil {
		t.Fatalf("a managed and a local set: %v", err)
	}
}

func TestMatchIsSafeOnOddInput(t *testing.T) {
	src := ruleDoc("action = \"deny\"\nhost = \"example.com\"") +
		ruleDoc("action = \"deny\"\nhost = \"*.x.*\"\nmatch = \"glob\"") +
		ruleDoc("action = \"deny\"\nhost = \"a+\"\nmatch = \"regex\"") +
		ruleDoc("action = \"deny\"\nip = \"10.0.0.0/8\"") +
		ruleDoc("action = \"deny\"\nip = \"::/0\"") +
		ruleDoc("action = \"deny\"\nprogram = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"") +
		ruleDoc("action = \"deny\"\nprogram = \"/bin/zsh\"\nchildren = true\nidentity = \"signer:x\"")
	m := matcherFor(t, src)
	huge := make([]Program, 10000)
	for i := range huge {
		huge[i] = Program{Path: strings.Repeat("p", 100), Groups: []string{"x"}}
	}
	odd := []Connection{
		{},
		{Direction: Direction(200), Account: Account(200), Protocol: 255, Port: 65535},
		{Host: strings.Repeat("a", 100000)},
		{Host: "\x00\xff\xfe..", Program: Program{Path: "\x00", ID: "\xff", Hash: "zz"}},
		{IP: netip.MustParseAddr("fe80::1%eth0")},
		{IP: netip.MustParseAddr("::ffff:10.1.1.1")},
		{Parents: huge},
		{Parents: make([]Program, 3)},
		{Host: "..", Program: Program{Path: `C:\`}},
	}
	for i, c := range odd {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("connection %d panicked: %v", i, r)
				}
			}()
			m.Match(Query{Profile: strings.Repeat("p", 1000)}, c)
		}()
	}
}

// A subordinate user id (a rootless container) counts as its login for a
// rule that holds back or notifies, and never for one that lets pass or
// hides.
func TestMatchAccountOfASubordinateUserID(t *testing.T) {
	c := baseConn()
	c.UID, c.Login, c.UIDKnown = 100005, 1000, true
	for action, want := range map[string]bool{"allow": false, "deny": true, "ask": true, "hide": false, "notify": true} {
		d := matcherFor(t, ruleDoc("account = \"1000\"\naction = \""+action+"\"")).Match(Query{}, c)
		if got := d.Matched || d.Hide || d.Notify; got != want || d.Unknown {
			t.Errorf("%s: %+v, want a match %v", action, d, want)
		}
	}
	// With the login not known, the rules that hold back or notify match, as
	// for every fact that is not known.
	u := c
	u.Login, u.LoginUnknown = u.UID, true
	for action, want := range map[string]bool{"allow": false, "deny": true, "ask": true, "hide": false, "notify": true} {
		d := matcherFor(t, ruleDoc("account = \"1000\"\naction = \""+action+"\"")).Match(Query{}, u)
		if got := d.Matched || d.Hide || d.Notify; got != want || (d.Matched && (!d.Unknown || d.Verdict != ActionDeny)) {
			t.Errorf("%s, login not known: %+v, want a match %v", action, d, want)
		}
	}
	// A rule by the subordinate id itself matches it alone.
	if d := matcherFor(t, ruleDoc("account = \"100005\"\naction = \"allow\"")).Match(Query{}, c); !d.Matched {
		t.Error("an allow by the subordinate id itself does not match")
	}
}
