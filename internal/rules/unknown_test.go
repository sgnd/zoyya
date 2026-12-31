package rules

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A rule that reads a fact the platform or the caller did not give fails
// closed: allow and hide do not match, deny and ask match and decide as deny
// marked unknown, notify still marks. Each row names one fact, the rule that
// reads it, and the connection or query that leaves it unknown.
func TestMatchUnknownFactFailsClosed(t *testing.T) {
	live := Query{Now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC), Inactive: func(RuleRef) bool { return false }}
	cases := []struct {
		name  string
		rule  string
		conn  func(*Connection)
		query Query
	}{
		{"account not known", `owner = "me"`, func(c *Connection) { c.Account = AccountUnknown }, live},
		{"account past the known values", `owner = "system"`, func(c *Connection) { c.Account = AccountSystem + 1 }, live},
		{"user id not known", `account = "1000"`, func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1000, 1000, false }, live},
		{"direction not known", `direction = "out"`, func(c *Connection) { c.Direction = DirectionAny }, live},
		{"direction past the known values", `direction = "in"`, func(c *Connection) { c.Direction = DirectionIn + 1 }, live},
		{"port not known on tcp", `port = 443`, func(c *Connection) { c.Port = 0 }, live},
		{"port not known, protocol not known", `port = "400-500"`, func(c *Connection) { c.Port, c.Protocol = 0, 0 }, live},
		{"port not known on sctp", `port = 443`, func(c *Connection) { c.Port, c.Protocol = 0, protocolSCTP }, live},
		{"host not known, domain", `host = "example.com"`, func(c *Connection) { c.Host = "" }, live},
		{"host not known, exact", "host = \"a.example.com\"\nmatch = \"exact\"", func(c *Connection) { c.Host = "" }, live},
		{"host not known, glob", "host = \"*.example.*\"\nmatch = \"glob\"", func(c *Connection) { c.Host = "" }, live},
		{"host not known, regex", "host = \"a\\\\.example\\\\.com\"\nmatch = \"regex\"", func(c *Connection) { c.Host = "" }, live},
		{"host too long to be a name", `host = "example.com"`, func(c *Connection) { c.Host = strings.Repeat("a.", 200) + "example.com" }, live},
		{"address not known, exact", `ip = "192.0.2.10"`, func(c *Connection) { c.IP = netip.Addr{} }, live},
		{"address not known, range", `ip = "2001:db8::/32"`, func(c *Connection) { c.IP = netip.Addr{} }, live},
		{"locality not known, public address", `net = "local"`, nil, live},
		{"path not known", `program = "/usr/bin/wget"`, func(c *Connection) { c.Program.Path = "" }, live},
		{"end time, no clock", `expires = "2026-12-14T10:05:00Z"`, nil, Query{Inactive: live.Inactive}},
		{"ends at quit, no callback", `expires = "quit"`, nil, Query{Now: live.Now}},
		{"ends at logout, no callback", `expires = "logout"`, nil, Query{Now: live.Now}},
		{"ends at restart, no callback", `expires = "restart"`, nil, Query{Now: live.Now}},
	}
	for _, tc := range cases {
		for _, action := range []string{"allow", "deny", "ask", "hide", "notify"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				m := matcherFor(t, ruleDoc(tc.rule+"\naction = \""+action+"\""))
				c := baseConn()
				if tc.conn != nil {
					tc.conn(&c)
				}
				d := m.Match(tc.query, c)
				switch action {
				case "allow":
					if d.Matched {
						t.Fatalf("an allow matched an unknown fact: %+v", d)
					}
				case "hide":
					if d.Hide {
						t.Fatalf("a hide matched an unknown fact: %+v", d)
					}
				case "notify":
					if !d.Notify || d.Matched {
						t.Fatalf("a notify did not mark an unknown fact: %+v", d)
					}
				default:
					if !d.Matched || d.Verdict != ActionDeny || !d.Unknown {
						t.Fatalf("decision = %+v, want a deny marked unknown", d)
					}
				}
			})
		}
	}
}

// The same facts, known, decide by what they are: the strict reading applies
// to a fact that is missing, not to one that is known.
func TestMatchKnownFactDecidesByItself(t *testing.T) {
	live := Query{Now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC), Inactive: func(RuleRef) bool { return false }}
	cases := []struct {
		name string
		rule string
		conn func(*Connection)
		want bool
	}{
		{"another account", `owner = "me"`, func(c *Connection) { c.Account = AccountOther }, false},
		{"the other direction", `direction = "out"`, func(c *Connection) { c.Direction = DirectionIn }, false},
		{"no port on icmp", `port = 443`, func(c *Connection) { c.Port, c.Protocol = 0, ProtocolICMP }, false},
		{"no port on icmpv6", `port = 443`, func(c *Connection) { c.Port, c.Protocol = 0, ProtocolICMPv6 }, false},
		{"no name", `host = "example.com"`, func(c *Connection) { c.Host, c.NoHost = "", true }, false},
		{"a name is read before NoHost", `host = "example.com"`, func(c *Connection) { c.NoHost = true }, true},
		{"remote", `net = "local"`, func(c *Connection) { c.Locality = LocalityRemote }, false},
		{"local, public address", `net = "local"`, func(c *Connection) { c.Locality = LocalityLocal }, true},
		{"no path", `program = "/usr/bin/curl"`, func(c *Connection) { c.Program.Path, c.Program.NoPath = "", true }, false},
		{"a path is read before NoPath", `program = "/usr/bin/curl"`, func(c *Connection) { c.Program.NoPath = true }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcherFor(t, ruleDoc(tc.rule+"\naction = \"deny\""))
			c := baseConn()
			tc.conn(&c)
			d := m.Match(live, c)
			if d.Matched != tc.want || d.Unknown {
				t.Fatalf("decision = %+v, want matched %v and not unknown", d, tc.want)
			}
		})
	}
}

// An ask that holds only because something is unknown must not take the place
// of a deny the connection would meet. The ask is more specific than the deny,
// so by precedence alone it would win. Each case runs with the rules in the
// person's own set and in the managed set.
func TestMatchAskThroughAnUnknownFactDoesNotBeatADeny(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		ask   string
		conn  func(*Connection)
		query Query
	}{
		{"end time, no clock", "program = \"/usr/bin/wget\"\nexpires = \"2026-12-14T10:05:00Z\"", nil, Query{}},
		{"event expiry, no callback", "program = \"/usr/bin/wget\"\nexpires = \"quit\"", nil, Query{Now: now}},
		{"local network, locality not known", "net = \"local\"", func(c *Connection) { c.IP = netip.MustParseAddr("2001:db8::7") }, Query{Now: now}},
		{"account not known", "owner = \"system\"\nhost = \"a.example.com\"", func(c *Connection) { c.Account = AccountUnknown }, Query{Now: now}},
		{"port not known", "port = 22\nhost = \"a.example.com\"", func(c *Connection) { c.Port = 0 }, Query{Now: now}},
	}
	for _, tc := range cases {
		for _, origin := range []Origin{OriginLocal, OriginManaged} {
			t.Run(tc.name+"/"+origin.String(), func(t *testing.T) {
				set, err := Parse([]byte(ruleDoc(tc.ask+"\naction = \"ask\"") + ruleDoc(`action = "deny"`)))
				if err != nil {
					t.Fatal(err)
				}
				for i := range set.Rules {
					set.Rules[i].Origin = origin
				}
				m, err := NewMatcher(set)
				if err != nil {
					t.Fatal(err)
				}
				c := baseConn()
				if tc.conn != nil {
					tc.conn(&c)
				}
				d := m.Match(tc.query, c)
				if !d.Matched || d.Verdict != ActionDeny {
					t.Fatalf("decision = %+v, want deny", d)
				}
			})
		}
	}
}

// The kernel program has an identifier and is known to have no path: a rule
// by path does not match it whatever its action, a rule by its identifier and
// a rule for any program do.
func TestMatchProgramWithNoPath(t *testing.T) {
	kernel := Program{ID: "kernel", NoPath: true, Groups: []string{GroupSystem}, Signature: SignatureNone}
	cases := []struct {
		rule string
		want bool
	}{
		{`program = "/usr/bin/curl"`, false},
		{`program = 'C:\Tools\tool.exe'`, false},
		{`program = "/usr/bin/curl"` + "\nchildren = true", false},
		{`program = "kernel"`, true},
		{`program = "*"`, true},
		{``, true},
		{`group = "system"`, true},
	}
	for _, tc := range cases {
		for _, action := range []string{"allow", "deny", "ask"} {
			t.Run(tc.rule+"/"+action, func(t *testing.T) {
				m := matcherFor(t, ruleDoc(tc.rule+"\naction = \""+action+"\""))
				c := baseConn()
				c.Program = kernel
				d := m.Match(Query{}, c)
				if d.Matched != tc.want || d.Unknown {
					t.Fatalf("decision = %+v, want matched %v and not unknown", d, tc.want)
				}
			})
		}
	}
}

// Without NoPath an empty path is not known, so a deny by path still holds.
func TestMatchEmptyPathWithoutNoPathIsNotKnown(t *testing.T) {
	m := matcherFor(t, ruleDoc("program = \"/usr/bin/curl\"\naction = \"deny\""))
	c := baseConn()
	c.Program = Program{ID: "kernel", Groups: []string{GroupSystem}}
	if d := m.Match(Query{}, c); !d.Matched || !d.Unknown || d.Verdict != ActionDeny {
		t.Fatalf("decision = %+v, want a deny marked unknown", d)
	}
}
