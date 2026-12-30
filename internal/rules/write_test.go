package rules

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMarshalGolden(t *testing.T) {
	set := Set{
		Mode: ModeAsk,
		Rules: []Rule{
			{ID: "web-1", Program: "/usr/bin/curl", Host: "*.github.com", Port: Port{443, 443}, Action: ActionAllow},
			{
				Program: "com.example.app", Via: "/usr/bin/ssh", Direction: DirectionOut, Owner: OwnerMe,
				Action: ActionDeny, Expires: Expiry{Kind: ExpiresOnRestart}, Profile: "public-wifi",
				Note: `asked on "2026-11-25" \ done`,
			},
			{
				Program: "/Applications/Tool.app/Contents/MacOS/tool", Children: true,
				Identity: "signer:Example Corp (ABCDE12345)", Owner: OwnerSystem, Direction: DirectionIn,
				Host: "cdn?.example.com", Match: MatchGlob, Port: Port{8000, 8100},
				Protocol: Protocol{Set: true, Number: ProtocolUDP}, Action: ActionAsk,
				Expires: Expiry{Kind: ExpiresAt, End: time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)}, Off: true, Priority: true,
				Protected: true, Profile: "office", Note: "all attributes",
			},
			{Group: GroupSystem, IP: "192.0.2.0/24", Protocol: Protocol{Set: true, Number: 47}, Action: ActionHide},
			{Signed: true, Net: NetLocal, Action: ActionNotify},
		},
	}
	want := `mode = "ask"

[[rule]]
id = "web-1"
program = "/usr/bin/curl"
host = "*.github.com"
port = 443
action = "allow"

[[rule]]
program = "com.example.app"
via = "/usr/bin/ssh"
owner = "me"
direction = "out"
action = "deny"
expires = "restart"
profile = "public-wifi"
note = "asked on \"2026-11-25\" \\ done"

[[rule]]
program = "/Applications/Tool.app/Contents/MacOS/tool"
children = true
identity = "signer:Example Corp (ABCDE12345)"
owner = "system"
direction = "in"
host = "cdn?.example.com"
match = "glob"
port = "8000-8100"
protocol = "udp"
action = "ask"
expires = "2026-12-14T10:05:00Z"
enabled = false
priority = true
protected = true
profile = "office"
note = "all attributes"

[[rule]]
group = "system"
ip = "192.0.2.0/24"
protocol = 47
action = "hide"

[[rule]]
signed = true
net = "local"
action = "notify"
`
	got, err := Marshal(set)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(got) != want {
		t.Fatalf("Marshal =\n%s\nwant\n%s", got, want)
	}
	back, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(Marshal): %v", err)
	}
	if !reflect.DeepEqual(back, set) {
		t.Fatalf("round trip changed the set:\n%+v\nwant\n%+v", back, set)
	}
}

func TestMarshalEmptyAndModeOnly(t *testing.T) {
	if got, err := Marshal(Set{}); err != nil || len(got) != 0 {
		t.Fatalf("Marshal(empty) = %q, %v", got, err)
	}
	if got, err := Marshal(Set{Mode: ModeBlockAll}); err != nil || string(got) != "mode = \"block-all\"\n" {
		t.Fatalf("Marshal(mode only) = %q, %v", got, err)
	}
}

func TestMarshalKeepsRuleOrder(t *testing.T) {
	set := Set{Rules: []Rule{
		{Host: "z.example.com", Action: ActionDeny},
		{Host: "a.example.com", Action: ActionAllow},
		{Host: "m.example.com", Action: ActionAsk},
	}}
	data, err := Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range back.Rules {
		if r.Host != set.Rules[i].Host {
			t.Fatalf("rule %d is %q, want %q", i+1, r.Host, set.Rules[i].Host)
		}
	}
}

func TestMarshalRefusesInvalidSets(t *testing.T) {
	_, err := Marshal(Set{Rules: []Rule{{Action: ActionDeny, Port: Port{Lo: 9, Hi: 3}}}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error = %v, want ErrInvalid", err)
	}
}

func TestMarshalIgnoresOrigin(t *testing.T) {
	set := Set{Rules: []Rule{{Action: ActionDeny, Origin: OriginManaged}}}
	got, err := Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "origin") || strings.Contains(string(got), "managed") {
		t.Fatalf("the origin leaked into the file:\n%s", got)
	}
}

func TestMarshalEscapesText(t *testing.T) {
	notes := []string{"plain", `quote " and backslash \`, "tab\there", "unicode ünï 例 \u2028 end", `\u0041`, `"""`, "'''"}
	for _, n := range notes {
		set := Set{Rules: []Rule{{Action: ActionDeny, Note: n}}}
		if n == "tab\there" {
			// a tab is a control character: refused, not escaped
			if _, err := Marshal(set); !errors.Is(err, ErrInvalid) {
				t.Errorf("note with a tab: error = %v, want ErrInvalid", err)
			}
			continue
		}
		data, err := Marshal(set)
		if err != nil {
			t.Errorf("Marshal(%q): %v", n, err)
			continue
		}
		back, err := Parse(data)
		if err != nil || back.Rules[0].Note != n {
			t.Errorf("note %q came back as %+v, %v", n, back, err)
		}
	}
}

// randomRule builds a rule that is valid by construction.
func randomRule(r *rand.Rand) Rule {
	pick := func(options ...string) string { return options[r.Intn(len(options))] }
	rule := Rule{Action: []Action{ActionAllow, ActionDeny, ActionAsk, ActionHide, ActionNotify}[r.Intn(5)]}

	switch r.Intn(5) {
	case 0: // any program
		if r.Intn(2) == 0 {
			rule.Signed = true
		}
	case 1:
		rule.Program = pick("/usr/bin/curl", "com.example.app", "Spotify", `C:\Tools\tool.exe`, "*", "/opt/a b/c")
		if rule.Program != "*" {
			switch r.Intn(3) {
			case 0:
				rule.Children = true
			case 1:
				rule.Via = pick("/usr/bin/ssh", "ping")
			}
			if rule.Via == "" && r.Intn(2) == 0 {
				rule.Identity = pick("signer:Example Corp (ABCDE12345)", "sha256:"+strings.Repeat("0f", 32))
			}
		}
	case 2:
		rule.Group = pick(GroupSystem, GroupSimulators)
		if r.Intn(3) == 0 {
			rule.Via = "/usr/bin/ssh"
		}
	}
	if rule.Owner = Owner(r.Intn(3)); rule.Owner == OwnerAnyone && r.Intn(2) == 0 {
		rule.Account = pick("0", "1000", "4294967294")
	}
	rule.Direction = Direction(r.Intn(3))

	switch r.Intn(6) {
	case 0:
		rule.Host = pick("example.com", "*.example.com", "a-b_c.example.org", "localhost", "*")
	case 1:
		rule.Host = pick("a.example.com", "x")
		rule.Match = MatchExact
	case 2:
		rule.Host = pick("cdn?.example.*", "*.x.*", "a*")
		rule.Match = MatchGlob
	case 3:
		rule.Host = pick("a+", "(cdn|img)[0-9]+\\.example\\.com", "[a-c]x")
		rule.Match = MatchRegex
	case 4:
		rule.IP = pick("192.0.2.1", "192.0.2.0/24", "192.0.2.1-192.0.2.9", "2001:db8::/32", "::1", "2001:db8::1-2001:db8::ff", "0.0.0.0/0")
	case 5:
		rule.Net = NetClass(1 + r.Intn(5))
	}

	protocols := []Protocol{{}, {Set: true, Number: ProtocolTCP}, {Set: true, Number: ProtocolUDP}, {Set: true, Number: ProtocolICMP}, {Set: true, Number: 47}, {Set: true, Number: 0}, {Set: true, Number: 255}}
	rule.Protocol = protocols[r.Intn(len(protocols))]
	isICMP := rule.Protocol.Set && (rule.Protocol.Number == ProtocolICMP || rule.Protocol.Number == ProtocolICMPv6)
	if !isICMP {
		switch r.Intn(3) {
		case 1:
			p := uint16(1 + r.Intn(65535))
			rule.Port = Port{p, p}
		case 2:
			lo := uint16(1 + r.Intn(60000))
			rule.Port = Port{lo, lo + uint16(1+r.Intn(5000))}
		}
	}

	switch r.Intn(6) {
	case 1:
		rule.Expires = Expiry{Kind: ExpiresAt, End: time.Unix(int64(1e9+r.Intn(3e9)), 0).UTC()}
	case 2:
		rule.Expires = Expiry{Kind: ExpiresOnQuit}
	case 3:
		rule.Expires = Expiry{Kind: ExpiresOnLogout}
	case 4:
		rule.Expires = Expiry{Kind: ExpiresOnRestart}
	}
	rule.Off = r.Intn(4) == 0
	rule.Priority = r.Intn(4) == 0
	rule.Protected = r.Intn(4) == 0
	if r.Intn(3) == 0 {
		rule.Profile = pick("office", "public-wifi", "a.b_c-1")
	}
	if r.Intn(3) == 0 {
		rule.Note = pick("note", `with "quotes" and \ backslash`, "ünï 例", "[[rule]] # not a table", "")
	}
	return rule
}

func randomSet(r *rand.Rand) Set {
	set := Set{Mode: []Mode{"", ModeSilentAllow, ModeSilentDeny, ModeAsk, ModeBlockAll}[r.Intn(5)]}
	for i, n := 0, r.Intn(8); i < n; i++ {
		rule := randomRule(r)
		if r.Intn(2) == 0 {
			rule.ID = fmt.Sprintf("id-%d.%d", i, r.Intn(100))
		}
		set.Rules = append(set.Rules, rule)
	}
	return set
}

func TestRoundTripProperty(t *testing.T) {
	r := rand.New(rand.NewSource(20261214))
	for i := 0; i < 2000; i++ {
		set := randomSet(r)
		if err := set.Validate(); err != nil {
			t.Fatalf("generator made an invalid set (iteration %d): %v\n%+v", i, err, set)
		}
		data, err := Marshal(set)
		if err != nil {
			t.Fatalf("Marshal (iteration %d): %v\n%+v", i, err, set)
		}
		back, err := Parse(data)
		if err != nil {
			t.Fatalf("Parse(Marshal) (iteration %d): %v\n%s", i, err, data)
		}
		if len(set.Rules) == 0 {
			set.Rules = nil
		}
		if !reflect.DeepEqual(back, set) {
			t.Fatalf("round trip changed the set (iteration %d):\n%+v\nwant\n%+v\nfile:\n%s", i, back, set, data)
		}
		again, err := Marshal(back)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("Marshal is not stable (iteration %d): %v\n%s\nvs\n%s", i, err, again, data)
		}
		if _, err := NewMatcher(back); err != nil {
			t.Fatalf("NewMatcher (iteration %d): %v", i, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	seeds := []string{
		"",
		"mode = \"ask\"\n",
		ruleDoc("action = \"deny\"\nhost = \"example.com\""),
		ruleDoc("action = \"allow\"\nip = \"10.0.0.0/8\"\nport = \"1-1024\"\nprotocol = 47\nexpires = \"90m\""),
		ruleDoc("action = \"ask\"\nhost = \"(a+)+$\"\nmatch = \"regex\""),
		ruleDoc("action = \"hide\"\nprogram = \"x\"\nvia = \"y\"\nnote = \"\\u00e9\""),
		"[[rule]]\n[[rule]]\n",
		"a = [[[[[[[[[[[[[[[[[[[[[[[",
		"[rule]\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := Parse(data)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error does not match ErrInvalid: %v", err)
			}
			return
		}
		if err := set.Validate(); err != nil {
			t.Fatalf("Parse accepted what Validate refuses: %v", err)
		}
		out, err := Marshal(set)
		if err != nil {
			t.Fatalf("Marshal(Parse(x)): %v", err)
		}
		back, err := Parse(out)
		if err != nil {
			t.Fatalf("Parse(Marshal(Parse(x))): %v\n%s", err, out)
		}
		if !reflect.DeepEqual(back, set) {
			t.Fatalf("parse(write(x)) != x:\n%+v\n%+v", back, set)
		}
		again, err := Marshal(back)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("Marshal is not stable: %v", err)
		}
		m, err := NewMatcher(set)
		if err != nil {
			t.Fatalf("NewMatcher refuses a parsed set: %v", err)
		}
		m.Match(Query{}, Connection{Host: "example.com", IP: netip.MustParseAddr("10.1.1.1"), Port: 80})
	})
}

func FuzzMatch(f *testing.F) {
	src := rulesFile(
		"action = \"deny\"\nhost = \"example.com\"",
		"action = \"deny\"\nhost = \"*.x.*\"\nmatch = \"glob\"",
		"action = \"deny\"\nhost = \"(a+)+$\"\nmatch = \"regex\"",
		"action = \"allow\"\nip = \"10.0.0.0/8\"",
		"action = \"allow\"\nip = \"2001:db8::1-2001:db8::ff\"",
		"action = \"ask\"\nnet = \"local\"",
		"action = \"allow\"\nprogram = \"/bin/zsh\"\nvia = \"/usr/bin/curl\"",
		"action = \"allow\"\nprogram = \"/bin/zsh\"\nchildren = true\nidentity = \"signer:x\"",
		"action = \"deny\"\nprogram = 'C:\\Tools\\t.exe'\nport = \"1-1000\"\nprotocol = \"tcp\"",
		"action = \"hide\"\nsigned = true",
	)
	set, err := Parse([]byte(src))
	if err != nil {
		f.Fatal(err)
	}
	m, err := NewMatcher(set)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("example.com", "10.1.2.3", "/bin/zsh", "curl", "x", uint16(80), uint8(6), uint8(1), uint8(1), true, "")
	f.Add("A.X.B.", "2001:db8::5", `C:\tools\T.EXE`, "", "signer", uint16(0), uint8(1), uint8(0), uint8(0), false, "office")
	f.Add(strings.Repeat("a", 300), "::ffff:10.0.0.1", "", "", "", uint16(65535), uint8(255), uint8(9), uint8(9), false, "")
	f.Add("\x00\xff", "", "\x00", "\xff", "\x00", uint16(1), uint8(0), uint8(2), uint8(2), true, "p")
	f.Fuzz(func(t *testing.T, host, ip, path, id, signer string, port uint16, proto, dir, account uint8, dns bool, profile string) {
		addr, _ := netip.ParseAddr(ip)
		sig := SignatureUnknown
		if signer != "" {
			sig = SignatureValid
		}
		c := Connection{
			Direction: Direction(dir), Account: Account(account), Host: host, IP: addr, Port: port, Protocol: proto, DNS: dns,
			Program: Program{Path: path, ID: id, Signer: signer, Signature: sig, Hash: id},
			Parents: []Program{{Path: id, ID: path, Signer: signer, Signature: SignatureValid}},
		}
		d := m.Match(Query{Profile: profile}, c)
		if d.Matched {
			switch d.Verdict {
			case ActionAllow, ActionDeny, ActionAsk:
			default:
				t.Fatalf("verdict %v is not allow, deny or ask", d.Verdict)
			}
			if d.Number < 1 || d.Number > len(set.Rules) {
				t.Fatalf("number %d out of range", d.Number)
			}
		}
	})
}
