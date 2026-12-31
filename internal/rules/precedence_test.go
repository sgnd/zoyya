package rules

import (
	"net/netip"
	"strings"
	"testing"
)

// winner returns the number of the rule that decides, 0 when none does.
func winner(t *testing.T, src string, c Connection) int {
	t.Helper()
	d := matcherFor(t, src).Match(Query{}, c)
	if !d.Matched {
		return 0
	}
	return d.Number
}

// rules builds a file from rule bodies; each body already holds its action.
func rulesFile(bodies ...string) string {
	var b strings.Builder
	for _, body := range bodies {
		b.WriteString(ruleDoc(body))
	}
	return b.String()
}

func localConn() Connection {
	c := baseConn()
	c.IP = netip.MustParseAddr("10.0.0.5")
	return c
}

// Each row: the rule listed second is the more specific one and must win,
// even though the rule listed first matches too and comes first in the file.
func TestPrecedencePairs(t *testing.T) {
	cases := []struct {
		name         string
		general      string // loses
		specific     string // wins
		change       func(*Connection)
		generalFirst bool
	}{
		{"priority over a specific rule", "host = \"a.example.com\"\nmatch = \"exact\"\nport = 443\nprotocol = \"tcp\"\nprogram = \"curl\"\naction = \"allow\"", "priority = true\naction = \"ask\"", nil, true},
		{"exact host over a cidr", "ip = \"203.0.113.0/24\"\naction = \"allow\"", "host = \"a.example.com\"\nmatch = \"exact\"\naction = \"deny\"", nil, true},
		{"exact host over the widest range", "ip = \"0.0.0.0/0\"\naction = \"allow\"", "host = \"a.example.com\"\nmatch = \"exact\"\naction = \"deny\"", nil, true},
		{"exact host over the widest ipv6 range", "ip = \"::/0\"\naction = \"allow\"", "host = \"a.example.com\"\nmatch = \"exact\"\naction = \"deny\"", func(c *Connection) { c.IP = netip.MustParseAddr("2001:db8::1") }, true},
		{"exact host over an arbitrary range", "ip = \"203.0.0.0-203.255.255.255\"\naction = \"allow\"", "host = \"a.example.com\"\nmatch = \"exact\"\naction = \"deny\"", nil, true},
		{"domain over a cidr", "ip = \"203.0.113.0/24\"\naction = \"allow\"", "host = \"example.com\"\naction = \"deny\"", nil, true},
		{"domain over the widest range", "ip = \"0.0.0.0/0\"\naction = \"allow\"", "host = \"example.com\"\naction = \"deny\"", nil, true},
		{"domain over the widest ipv6 range", "ip = \"::/0\"\naction = \"allow\"", "host = \"example.com\"\naction = \"deny\"", func(c *Connection) { c.IP = netip.MustParseAddr("2001:db8::1") }, true},
		{"glob over a cidr", "ip = \"203.0.113.0/24\"\naction = \"allow\"", "host = \"*.example.*\"\nmatch = \"glob\"\naction = \"deny\"", nil, true},
		{"regex over a cidr", "ip = \"203.0.113.0/24\"\naction = \"allow\"", "host = \"a\\\\.example\\\\.com\"\nmatch = \"regex\"\naction = \"deny\"", nil, true},
		{"a cidr over dns servers", "net = \"dns\"\naction = \"allow\"", "ip = \"203.0.113.0/24\"\naction = \"deny\"", func(c *Connection) { c.DNS = true }, true},
		{"local network over the widest range", "ip = \"0.0.0.0/0\"\naction = \"allow\"", "net = \"local\"\naction = \"deny\"", func(c *Connection) { c.IP = netip.MustParseAddr("10.0.0.5"); c.Locality = LocalityLocal }, true},
		{"ip over cidr", "ip = \"203.0.113.0/24\"\naction = \"allow\"", "ip = \"203.0.113.7\"\naction = \"allow\"", nil, true},
		{"smaller cidr over larger", "ip = \"203.0.0.0/16\"\naction = \"allow\"", "ip = \"203.0.113.0/24\"\naction = \"allow\"", nil, true},
		{"smaller range over larger", "ip = \"203.0.113.0-203.0.113.200\"\naction = \"allow\"", "ip = \"203.0.113.5-203.0.113.9\"\naction = \"allow\"", nil, true},
		{"range as narrow as a cidr is a tie broken by order", "ip = \"203.0.113.0-203.0.113.127\"\naction = \"allow\"", "ip = \"203.0.113.0/25\"\naction = \"allow\"", nil, true},
		{"exact host over domain", "host = \"example.com\"\naction = \"allow\"", "host = \"a.example.com\"\nmatch = \"exact\"\naction = \"allow\"", nil, true},
		{"deeper domain over shallower", "host = \"example.com\"\naction = \"allow\"", "host = \"a.example.com\"\naction = \"allow\"", nil, true},
		{"strict subdomains over the apex form", "host = \"example.com\"\naction = \"allow\"", "host = \"*.example.com\"\naction = \"allow\"", nil, true},
		{"domain over glob", "host = \"*.example.*\"\nmatch = \"glob\"\naction = \"allow\"", "host = \"example.com\"\naction = \"allow\"", nil, true},
		{"more literal glob over less", "host = \"*.com\"\nmatch = \"glob\"\naction = \"allow\"", "host = \"a.*.com\"\nmatch = \"glob\"\naction = \"allow\"", nil, true},
		{"glob over regex", "host = \"a.*\"\nmatch = \"regex\"\naction = \"allow\"", "host = \"a.*.*\"\nmatch = \"glob\"\naction = \"allow\"", nil, true},
		{"regex over dns servers", "net = \"dns\"\naction = \"allow\"", "host = \".+\\\\.example\\\\.com\"\nmatch = \"regex\"\naction = \"allow\"", func(c *Connection) { c.DNS = true }, true},
		{"dns servers over broadcast", "net = \"broadcast\"\naction = \"allow\"", "net = \"dns\"\naction = \"allow\"", func(c *Connection) { c.DNS = true; c.IP = netip.MustParseAddr("255.255.255.255") }, true},
		{"multicast over bonjour", "net = \"bonjour\"\naction = \"allow\"", "net = \"multicast\"\naction = \"allow\"", func(c *Connection) { c.IP = netip.MustParseAddr("224.0.0.251") }, true},
		{"local network over any destination", "action = \"allow\"", "net = \"local\"\naction = \"allow\"", func(c *Connection) { c.IP = netip.MustParseAddr("10.0.0.5"); c.Locality = LocalityLocal }, true},
		{"single port over range", "port = \"400-500\"\naction = \"allow\"", "port = 443\naction = \"allow\"", nil, true},
		{"smaller port range over larger", "port = \"1-1000\"\naction = \"allow\"", "port = \"400-500\"\naction = \"allow\"", nil, true},
		{"port range over any port", "action = \"allow\"", "port = \"1-65535\"\naction = \"allow\"", nil, true},
		{"named protocol over any", "action = \"allow\"", "protocol = \"tcp\"\naction = \"allow\"", nil, true},
		{"named program over any program", "action = \"allow\"", "program = \"curl\"\naction = \"allow\"", nil, true},
		{"named program over a group", "group = \"system\"\naction = \"allow\"", "program = \"curl\"\naction = \"allow\"", func(c *Connection) { c.Program.Groups = []string{GroupSystem} }, true},
		{"group over signed any program", "signed = true\naction = \"allow\"", "group = \"system\"\naction = \"allow\"", func(c *Connection) { c.Program.Groups = []string{GroupSystem} }, true},
		{"signed any program over any program", "action = \"allow\"", "signed = true\naction = \"allow\"", nil, true},
		{"via pair over a single program", "program = \"zsh\"\nchildren = true\naction = \"allow\"", "program = \"zsh\"\nvia = \"curl\"\naction = \"allow\"", func(c *Connection) { c.Parents = []Program{{ID: "zsh"}} }, true},
		{"named account over anyone", "action = \"allow\"", "account = \"1000\"\naction = \"allow\"", func(c *Connection) { c.UID, c.Login, c.UIDKnown = 1000, 1000, true }, true},
		{"named owner over anyone", "action = \"allow\"", "owner = \"me\"\naction = \"allow\"", nil, true},
		{"named direction over any", "action = \"allow\"", "direction = \"out\"\naction = \"allow\"", nil, true},
		{"deny over allow", "action = \"allow\"", "action = \"deny\"", nil, true},
		{"allow over ask", "action = \"ask\"", "action = \"allow\"", nil, true},
		{"deny over ask", "action = \"ask\"", "action = \"deny\"", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseConn()
			if tc.change != nil {
				tc.change(&c)
			}
			if strings.HasPrefix(tc.name, "range as narrow") {
				// Equal width: the order of the file decides.
				if got := winner(t, rulesFile(tc.general, tc.specific), c); got != 1 {
					t.Fatalf("winner = %d, want 1 (a tie goes to the earlier rule)", got)
				}
				return
			}
			if got := winner(t, rulesFile(tc.general, tc.specific), c); got != 2 {
				t.Fatalf("general first: winner = %d, want 2", got)
			}
			if got := winner(t, rulesFile(tc.specific, tc.general), c); got != 1 {
				t.Fatalf("specific first: winner = %d, want 1", got)
			}
		})
	}
}

// The criteria apply top to bottom: a rule that is better at one step beats a
// rule that is better at every later step.
func TestPrecedenceOrderOfCriteria(t *testing.T) {
	type dim struct {
		name          string
		better, worse string
	}
	// From the first step to the last. Action is last: deny is better than ask.
	dims := []dim{
		{"priority", "priority = true", ""},
		{"destination", "host = \"a.example.com\"\nmatch = \"exact\"", "net = \"local\""},
		{"port", "port = 443", "port = \"400-500\""},
		{"protocol", "protocol = \"tcp\"", ""},
		{"program", "program = \"/usr/bin/curl\"", ""},
		{"owner", "owner = \"me\"", ""},
		{"direction", "direction = \"out\"", ""},
		{"action", "action = \"deny\"", "action = \"ask\""},
	}
	build := func(upTo int, strong bool) string {
		// A rule that is "better" at steps after upTo when strong is false,
		// and at the step upTo itself when strong is true.
		var parts []string
		for i, d := range dims {
			var pick string
			switch {
			case i < upTo:
				pick = d.better // equal on earlier steps
			case i == upTo:
				if strong {
					pick = d.better
				} else {
					pick = d.worse
				}
			default:
				if strong {
					pick = d.worse
				} else {
					pick = d.better
				}
			}
			if pick != "" {
				parts = append(parts, pick)
			}
		}
		return strings.Join(parts, "\n")
	}
	for i, d := range dims {
		t.Run(d.name, func(t *testing.T) {
			strong := build(i, true)
			weak := build(i, false)
			c := localConn()
			c.Host = "a.example.com"
			// the weak rule is listed first so the file order cannot help the strong one
			if got := winner(t, rulesFile(weak, strong), c); got != 2 {
				t.Fatalf("winner = %d, want 2\nstrong:\n%s\nweak:\n%s", got, strong, weak)
			}
		})
	}
}

// The finer steps inside a criterion rank as high as the criterion: a rule
// that is better at the via step or at the width of its range beats a rule
// that is better at every later step. Swapping any of them fails a row.
func TestPrecedenceFinerStepsBeforeLaterCriteria(t *testing.T) {
	weakTail := "\nowner = \"me\"\ndirection = \"out\"\naction = \"deny\""
	laterAll := "\nport = 443\nprotocol = \"tcp\"\nowner = \"me\"\ndirection = \"out\"\naction = \"deny\""
	cases := []struct {
		name         string
		weak, strong string
	}{
		{"via over owner, direction and action", "program = \"/bin/zsh\"\nchildren = true" + weakTail, "program = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"\naction = \"ask\""},
		{"a named program over a via pair of a group", "group = \"system\"\nvia = \"/usr/bin/curl\"" + weakTail, "program = \"/bin/zsh\"\nchildren = true\naction = \"ask\""},
		{"a narrower cidr over port, protocol and the rest", "ip = \"203.0.0.0/16\"\nprogram = \"curl\"" + laterAll, "ip = \"203.0.113.0/24\"\nport = \"400-500\"\naction = \"ask\""},
		{"a narrower range over port, protocol and the rest", "ip = \"203.0.113.0-203.0.113.200\"" + laterAll, "ip = \"203.0.113.5-203.0.113.9\"\nport = \"400-500\"\naction = \"ask\""},
		{"a deeper domain over port, protocol and the rest", "host = \"example.com\"" + laterAll, "host = \"a.example.com\"\nport = \"400-500\"\naction = \"ask\""},
		{"below the domain only over port, protocol and the rest", "host = \"example.com\"" + laterAll, "host = \"*.example.com\"\nport = \"400-500\"\naction = \"ask\""},
		{"a glob with more literals over port, protocol and the rest", "host = \"*.com\"\nmatch = \"glob\"" + laterAll, "host = \"a.*.com\"\nmatch = \"glob\"\nport = \"400-500\"\naction = \"ask\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseConn()
			c.Parents = []Program{{Path: "/bin/zsh", ID: "zsh", Groups: []string{GroupSystem}}}
			if got := winner(t, rulesFile(tc.weak, tc.strong), c); got != 2 {
				t.Fatalf("winner = %d, want 2\nstrong:\n%s\nweak:\n%s", got, tc.strong, tc.weak)
			}
		})
	}
}

// An exact IP and an exact host are one level: neither is more specific than
// the other. A range of one address is an exact IP.
func TestPrecedenceExactIPAndExactHostAreOneLevel(t *testing.T) {
	host := "host = \"a.example.com\"\nmatch = \"exact\""
	for _, ip := range []string{"203.0.113.7", "203.0.113.7/32", "203.0.113.7-203.0.113.7"} {
		for _, order := range []string{"host first", "ip first"} {
			// same action: the earlier rule wins
			a, b := host+"\naction = \"allow\"", "ip = \""+ip+"\"\naction = \"allow\""
			want := 1
			if order == "ip first" {
				a, b = b, a
			}
			if got := winner(t, rulesFile(a, b), baseConn()); got != want {
				t.Errorf("%s, %s: winner = %d, want %d (a tie goes to the earlier rule)", ip, order, got, want)
			}
			// different actions: deny decides, wherever it is
			a, b = host+"\naction = \"allow\"", "ip = \""+ip+"\"\naction = \"deny\""
			if order == "ip first" {
				a, b = b, a
			}
			wantDeny := 2
			if order == "ip first" {
				wantDeny = 1
			}
			if got := winner(t, rulesFile(a, b), baseConn()); got != wantDeny {
				t.Errorf("%s, %s: winner = %d, want the deny rule %d", ip, order, got, wantDeny)
			}
		}
	}
}

// A range as wide as the whole address space says nothing about the
// destination, so it ranks with a rule that names none.
func TestPrecedenceWidestRangeRanksAsAnyDestination(t *testing.T) {
	for _, wide := range []string{"0.0.0.0/0", "0.0.0.0-255.255.255.255"} {
		// the later criterion (a named protocol) decides, because the destinations tie
		src := rulesFile("ip = \""+wide+"\"\naction = \"allow\"", "protocol = \"tcp\"\naction = \"allow\"")
		if got := winner(t, src, baseConn()); got != 2 {
			t.Errorf("%s: winner = %d, want 2: the range must not outrank a rule with no destination", wide, got)
		}
	}
	// a range that is wide but not the whole space still counts as a range
	src := rulesFile("protocol = \"tcp\"\naction = \"allow\"", "ip = \"128.0.0.0/1\"\naction = \"allow\"")
	c := baseConn()
	c.IP = netip.MustParseAddr("203.0.113.7")
	if got := winner(t, src, c); got != 2 {
		t.Errorf("/1: winner = %d, want 2", got)
	}
}

// A * in a glob stays inside one label.
func TestGlobStarMatchesOneLabel(t *testing.T) {
	rule := rulesFile("host = \"example.*\"\nmatch = \"glob\"\naction = \"allow\"")
	for host, want := range map[string]int{"example.com": 1, "example.attacker.net": 0} {
		c := baseConn()
		c.Host = host
		if got := winner(t, rule, c); got != want {
			t.Errorf("example.* against %s: winner = %d, want %d", host, got, want)
		}
	}
}

// A pattern that matches every name ranks as any host, so a deny on an
// address range beats it; a pattern that names something still ranks above.
func TestMatchAllPatternRanksBelowRange(t *testing.T) {
	deny := "ip = \"203.0.113.0/24\"\naction = \"deny\""
	for _, wide := range []string{"host = \".+\"\nmatch = \"regex\"", "host = \".*\"\nmatch = \"regex\"", "host = \"[^ ]+\"\nmatch = \"regex\""} {
		if got := winner(t, rulesFile(wide+"\naction = \"allow\"", deny), baseConn()); got != 2 {
			t.Errorf("%q: winner = %d, want 2: the range deny must win", wide, got)
		}
	}
	for _, narrow := range []string{"host = \"?.example.com\"\nmatch = \"glob\"", "host = \".+\\\\.example\\\\.com\"\nmatch = \"regex\""} {
		if got := winner(t, rulesFile(deny, narrow+"\naction = \"allow\""), baseConn()); got != 2 {
			t.Errorf("%q: winner = %d, want 2: a named pattern ranks above a range", narrow, got)
		}
	}
}

// A regular expression ranks as a regular expression only when every name it
// matches ends with a fixed text that holds a dot and a label after it, or the
// whole pattern is fixed text. One that matches nearly every name ranks as any
// host, so a deny on an address range beats it.
func TestRegexRanksByFixedSuffix(t *testing.T) {
	deny := "ip = \"203.0.113.0/24\"\naction = \"deny\""
	wide := []string{
		`[a-z0-9.-]{2,}`,
		`(?:[^.]+\\.)*[^.]+`,
		`.+\\..+`,
		`foo\\.com|.+`,
		`.+\\.?`,
		`[a-z.]+\\.[a-z]+`,
	}
	for _, re := range wide {
		src := rulesFile("host = \""+re+"\"\nmatch = \"regex\"\naction = \"allow\"", deny)
		if got := winner(t, src, baseConn()); got != 2 {
			t.Errorf("%s: winner = %d, want 2: the range deny must win", re, got)
		}
	}
	named := map[string]string{
		`api[0-9]+\\.example\\.com`: "api7.example.com",
		`.+\\.example\\.com`:        "a.example.com",
		`(?:a|b)\\.example\\.com`:   "b.example.com",
		`localhost`:                 "localhost",
		`.+\\.com`:                  "a.example.com",
	}
	for re, host := range named {
		src := rulesFile(deny, "host = \""+re+"\"\nmatch = \"regex\"\naction = \"allow\"")
		c := baseConn()
		c.Host = host
		if got := winner(t, src, c); got != 2 {
			t.Errorf("%s: winner = %d, want 2: a regex with a fixed domain ranks above a range", re, got)
		}
	}
}

// Hide and notify rules, even with priority, leave the verdict as the other
// rules make it.
func TestHideAndNotifyNeverChangeTheVerdict(t *testing.T) {
	for _, base := range []string{"action = \"deny\"", "action = \"allow\"", "action = \"ask\""} {
		want := matcherFor(t, rulesFile(base)).Match(Query{}, baseConn())
		for _, mark := range []string{"hide", "notify"} {
			src := rulesFile("priority = true\nhost = \"a.example.com\"\nmatch = \"exact\"\naction = \""+mark+"\"", base)
			d := matcherFor(t, src).Match(Query{}, baseConn())
			if d.Matched != want.Matched || d.Verdict != want.Verdict || d.Number != 2 {
				t.Errorf("%s over %s: verdict %v (rule %d), want %v", mark, base, d.Verdict, d.Number, want.Verdict)
			}
		}
	}
	if d := matcherFor(t, rulesFile("action = \"hide\"", "action = \"notify\"")).Match(Query{}, baseConn()); d.Matched {
		t.Errorf("hide and notify alone decided: %v", d.Verdict)
	}
}

func TestPrecedenceTieGoesToTheEarlierRule(t *testing.T) {
	src := rulesFile("host = \"example.com\"\naction = \"allow\"", "host = \"example.com\"\naction = \"allow\"")
	if got := winner(t, src, baseConn()); got != 1 {
		t.Fatalf("winner = %d, want 1", got)
	}
}

func TestPrecedenceDisabledRuleDoesNotCount(t *testing.T) {
	src := rulesFile("action = \"deny\"\nhost = \"a.example.com\"\nmatch = \"exact\"\nenabled = false", "action = \"allow\"")
	if got := winner(t, src, baseConn()); got != 2 {
		t.Fatalf("winner = %d, want 2", got)
	}
}

func TestPrecedenceDefaultsOfDesignExample(t *testing.T) {
	// A narrow allow beats a broad deny, a broad deny beats a broad ask.
	src := rulesFile(
		"program = \"curl\"\naction = \"deny\"",
		"program = \"curl\"\nhost = \"example.com\"\nport = 443\naction = \"allow\"",
		"action = \"ask\"",
	)
	if got := winner(t, src, baseConn()); got != 2 {
		t.Fatalf("winner = %d, want 2", got)
	}
	other := baseConn()
	other.Host = "other.org"
	if got := winner(t, src, other); got != 1 {
		t.Fatalf("winner = %d, want 1", got)
	}
	unknown := baseConn()
	unknown.Program = Program{Path: "/usr/bin/wget", ID: "wget"}
	unknown.Host = "other.org"
	if got := winner(t, src, unknown); got != 3 {
		t.Fatalf("winner = %d, want 3", got)
	}
}

func TestOrderedListsRulesByPrecedence(t *testing.T) {
	m := matcherFor(t, rulesFile(
		"action = \"ask\"",
		"host = \"example.com\"\naction = \"allow\"",
		"host = \"example.com\"\naction = \"deny\"",
		"priority = true\naction = \"ask\"",
		"ip = \"192.0.2.1\"\naction = \"allow\"",
	))
	got := m.Ordered()
	var numbers []int
	for _, r := range got {
		numbers = append(numbers, r.Number)
	}
	want := []int{4, 5, 3, 2, 1}
	if len(numbers) != len(want) {
		t.Fatalf("Ordered = %v, want %v", numbers, want)
	}
	for i := range want {
		if numbers[i] != want[i] {
			t.Fatalf("Ordered = %v, want %v", numbers, want)
		}
	}
	got[0].Rule.Action = ActionNone
	if m.Ordered()[0].Rule.Action == ActionNone {
		t.Fatal("Ordered hands out the matcher's own rules")
	}
}

func TestTiers(t *testing.T) {
	managed := func(body string) Set {
		s, err := ParseAs([]byte(ruleDoc(body)), OriginManaged)
		if err != nil {
			t.Fatalf("ParseAs: %v", err)
		}
		return s
	}
	local := func(body string) Set {
		s, err := Parse([]byte(ruleDoc(body)))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return s
	}
	cases := []struct {
		name        string
		managed     Set
		local       Set
		wantMatched bool
		wantVerdict Action
		wantOrigin  Origin
	}{
		{"managed deny is final over a local allow", managed(`action = "deny"`), local("action = \"allow\"\nhost = \"a.example.com\"\nmatch = \"exact\"\nport = 443\npriority = true"), true, ActionDeny, OriginManaged},
		{"managed deny is final over a local ask", managed(`action = "deny"`), local(`action = "ask"`), true, ActionDeny, OriginManaged},
		{"managed allow does not stop a local deny", managed(`action = "allow"`), local(`action = "deny"`), true, ActionDeny, OriginLocal},
		{"managed allow does not stop a local ask", managed(`action = "allow"`), local(`action = "ask"`), true, ActionAsk, OriginLocal},
		{"a local allow cannot loosen a managed ask", managed(`action = "ask"`), local(`action = "allow"`), true, ActionAsk, OriginManaged},
		{"a local deny tightens a managed ask", managed(`action = "ask"`), local(`action = "deny"`), true, ActionDeny, OriginLocal},
		{"managed allow beats a local allow", managed(`action = "allow"`), local(`action = "allow"`), true, ActionAllow, OriginManaged},
		{"local priority does not leave its tier", managed(`action = "deny"`), local("action = \"allow\"\npriority = true"), true, ActionDeny, OriginManaged},
		{"a managed rule that does not match leaves the local one", managed("action = \"deny\"\nhost = \"other.org\""), local(`action = "allow"`), true, ActionAllow, OriginLocal},
		{"only managed", managed(`action = "allow"`), Set{}, true, ActionAllow, OriginManaged},
		{"nothing matches", managed("action = \"deny\"\nhost = \"other.org\""), local("action = \"deny\"\nhost = \"other.org\""), false, ActionNone, OriginLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// the order in which the sets are given must not matter
			for _, sets := range [][]Set{{tc.managed, tc.local}, {tc.local, tc.managed}} {
				m, err := NewMatcher(sets...)
				if err != nil {
					t.Fatalf("NewMatcher: %v", err)
				}
				d := m.Match(Query{}, baseConn())
				if d.Matched != tc.wantMatched {
					t.Fatalf("Matched = %v, want %v (%+v)", d.Matched, tc.wantMatched, d)
				}
				if !tc.wantMatched {
					continue
				}
				if d.Verdict != tc.wantVerdict || d.Origin != tc.wantOrigin || d.Rule.Origin != tc.wantOrigin {
					t.Fatalf("decision = %+v, want %v from %v", d, tc.wantVerdict, tc.wantOrigin)
				}
			}
		})
	}
}

// A program that is not known gets, across the two tiers, a verdict at least as
// strict as the true program x would: a managed deny stays final, a local deny
// still tightens a managed allow, and a local allow still cannot loosen a
// managed ask, which decides as deny when it matched only because the program
// is not known. The precedence itself does not change: a rule that outranks
// the deny for x outranks it for an unknown program too.
func TestTiersWithAnUnknownProgram(t *testing.T) {
	sets := func(managed, local string) []Set {
		m, err := ParseAs([]byte(ruleDoc(managed)), OriginManaged)
		if err != nil {
			t.Fatalf("ParseAs: %v", err)
		}
		l, err := Parse([]byte(ruleDoc(local)))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return []Set{m, l}
	}
	x := Program{Path: "/usr/bin/x", ID: "x", Signature: SignatureNone}
	cases := []struct {
		name        string
		sets        []Set
		wantVerdict Action // for x
		wantUnknown Action // for a program that is not known
		wantOrigin  Origin
	}{
		{"a local deny of x tightens a managed allow", sets("program = \"*\"\nhost = \"h.example\"\naction = \"allow\"", "program = \"/usr/bin/x\"\naction = \"deny\""), ActionDeny, ActionDeny, OriginLocal},
		{"a managed deny of x is final over a local allow", sets("program = \"/usr/bin/x\"\naction = \"deny\"", "program = \"*\"\naction = \"allow\"\npriority = true"), ActionDeny, ActionDeny, OriginManaged},
		{"a local allow cannot loosen a managed ask of x", sets("program = \"x\"\naction = \"ask\"", "host = \"h.example\"\nmatch = \"exact\"\naction = \"allow\"\npriority = true"), ActionAsk, ActionDeny, OriginManaged},
		{"a narrower allow still outranks a deny of x", []Set{mustParse(t, rulesFile("program = \"/usr/bin/x\"\naction = \"deny\"", "host = \"h.example\"\nmatch = \"exact\"\naction = \"allow\""))}, ActionAllow, ActionAllow, OriginLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewMatcher(tc.sets...)
			if err != nil {
				t.Fatalf("NewMatcher: %v", err)
			}
			for _, p := range []Program{x, {}} {
				want := tc.wantVerdict
				if p.Path == "" {
					want = tc.wantUnknown
				}
				c := baseConn()
				c.Program, c.Host = p, "h.example"
				d := m.Match(Query{}, c)
				if !d.Matched || d.Verdict != want || d.Origin != tc.wantOrigin {
					t.Fatalf("program %+v: decision = %+v, want %v from %v", p, d, want, tc.wantOrigin)
				}
			}
		})
	}
}

// A local ask that matched only because the program is not known decides as
// deny, so it tightens a managed ask like any local deny would.
func TestTiersALocalAskOfAnUnknownProgramIsADeny(t *testing.T) {
	managed, err := ParseAs([]byte(ruleDoc("host = \"h.example\"\naction = \"ask\"")), OriginManaged)
	if err != nil {
		t.Fatalf("ParseAs: %v", err)
	}
	m, err := NewMatcher(managed, mustParse(t, ruleDoc("program = \"/usr/bin/x\"\naction = \"ask\"")))
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	for _, tc := range []struct {
		program Program
		verdict Action
		origin  Origin
	}{
		{Program{Path: "/usr/bin/x", ID: "x", Signature: SignatureNone}, ActionAsk, OriginManaged},
		{Program{}, ActionDeny, OriginLocal},
	} {
		c := baseConn()
		c.Program, c.Host = tc.program, "h.example"
		if d := m.Match(Query{}, c); !d.Matched || d.Verdict != tc.verdict || d.Origin != tc.origin {
			t.Fatalf("program %+v: decision = %+v, want %v from %v", tc.program, d, tc.verdict, tc.origin)
		}
	}
}

func mustParse(t *testing.T, src string) Set {
	t.Helper()
	s, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestTiersOrderedListsManagedFirst(t *testing.T) {
	managed, _ := ParseAs([]byte(rulesFile("action = \"ask\"", "host = \"example.com\"\naction = \"allow\"")), OriginManaged)
	local, _ := Parse([]byte(rulesFile("ip = \"192.0.2.1\"\naction = \"deny\"")))
	m, err := NewMatcher(local, managed)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	got := m.Ordered()
	if len(got) != 3 || got[0].Origin != OriginManaged || got[0].Number != 2 || got[1].Origin != OriginManaged || got[2].Origin != OriginLocal {
		t.Fatalf("Ordered = %+v", got)
	}
}

func TestMatchEffectsAcrossTiers(t *testing.T) {
	managed, _ := ParseAs([]byte(ruleDoc("action = \"hide\"")), OriginManaged)
	local, _ := Parse([]byte(ruleDoc("action = \"allow\"")))
	m, err := NewMatcher(managed, local)
	if err != nil {
		t.Fatal(err)
	}
	d := m.Match(Query{}, baseConn())
	if !d.Matched || d.Verdict != ActionAllow || !d.Hide {
		t.Fatalf("decision = %+v", d)
	}
}
