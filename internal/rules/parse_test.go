package rules

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ruleDoc wraps one rule body into a file with a single [[rule]].
func ruleDoc(body string) string { return "[[rule]]\n" + body + "\n" }

func TestParseDesignExample(t *testing.T) {
	src := `mode = "ask"

[[rule]]
program = "/usr/bin/curl"
host = "*.github.com"
port = 443
action = "allow"

[[rule]]
program = "com.example.app"   # identity by code signature
via = "/usr/bin/ssh"
direction = "out"
owner = "me"
action = "deny"
expires = "restart"
profile = "public-wifi"
note = "asked on 2026-11-25"
`
	got, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := Set{
		Mode: ModeAsk,
		Rules: []Rule{
			{Program: "/usr/bin/curl", Host: "*.github.com", Port: Port{443, 443}, Action: ActionAllow},
			{
				Program: "com.example.app", Via: "/usr/bin/ssh", Direction: DirectionOut, Owner: OwnerMe,
				Action: ActionDeny, Expires: Expiry{Kind: ExpiresOnRestart}, Profile: "public-wifi",
				Note: "asked on 2026-11-25",
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse =\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseEveryAttribute(t *testing.T) {
	src := ruleDoc(`program = "/Applications/Tool.app/Contents/MacOS/tool"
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
id = "tool-1"
enabled = false
priority = true
protected = true
profile = "office"
note = "all attributes"`)
	got, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := Rule{
		Program: "/Applications/Tool.app/Contents/MacOS/tool", Children: true,
		Identity: "signer:Example Corp (ABCDE12345)", Owner: OwnerSystem, Direction: DirectionIn,
		Host: "cdn?.example.com", Match: MatchGlob, Port: Port{8000, 8100},
		Protocol: Protocol{Set: true, Number: ProtocolUDP}, Action: ActionAsk,
		Expires: Expiry{Kind: ExpiresAt, End: time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)}, ID: "tool-1", Off: true, Priority: true,
		Protected: true, Profile: "office", Note: "all attributes",
	}
	if len(got.Rules) != 1 || !reflect.DeepEqual(got.Rules[0], want) {
		t.Fatalf("Parse =\n%+v\nwant\n%+v", got.Rules, want)
	}
}

func TestParseDestinationForms(t *testing.T) {
	cases := []struct {
		name, body string
		check      func(Rule) bool
	}{
		{"domain", `host = "example.com"` + "\naction = \"deny\"", func(r Rule) bool { return r.Host == "example.com" && r.Match == MatchDomain }},
		{"exact", "host = \"www.example.com\"\nmatch = \"exact\"\naction = \"deny\"", func(r Rule) bool { return r.Match == MatchExact }},
		{"regex", "host = \"^(cdn|img)[0-9]+\\\\.example\\\\.com$\"\nmatch = \"regex\"\naction = \"deny\"", func(r Rule) bool { return r.Match == MatchRegex }},
		{"ip", "ip = \"192.0.2.1\"\naction = \"deny\"", func(r Rule) bool { return r.IP == "192.0.2.1" }},
		{"cidr", "ip = \"192.0.2.0/24\"\naction = \"deny\"", func(r Rule) bool { return r.IP == "192.0.2.0/24" }},
		{"range", "ip = \"192.0.2.1-192.0.2.9\"\naction = \"deny\"", func(r Rule) bool { return r.IP == "192.0.2.1-192.0.2.9" }},
		{"ipv6 cidr", "ip = \"2001:db8::/32\"\naction = \"deny\"", func(r Rule) bool { return r.IP == "2001:db8::/32" }},
		{"net local", "net = \"local\"\naction = \"allow\"", func(r Rule) bool { return r.Net == NetLocal }},
		{"net broadcast", "net = \"broadcast\"\naction = \"allow\"", func(r Rule) bool { return r.Net == NetBroadcast }},
		{"net multicast", "net = \"multicast\"\naction = \"allow\"", func(r Rule) bool { return r.Net == NetMulticast }},
		{"net bonjour", "net = \"bonjour\"\naction = \"allow\"", func(r Rule) bool { return r.Net == NetBonjour }},
		{"net dns", "net = \"dns\"\naction = \"allow\"", func(r Rule) bool { return r.Net == NetDNS }},
		{"wildcard host", "host = \"*\"\naction = \"deny\"", func(r Rule) bool { return r.Host == "*" }},
		{"glob at its length limit", "host = \"" + strings.Repeat("a", 127) + "*\"\nmatch = \"glob\"\naction = \"deny\"", func(r Rule) bool { return len(r.Host) == 128 }},
		{"wildcard program", "program = \"*\"\naction = \"deny\"", func(r Rule) bool { return r.Program == "*" }},
		{"group system", "group = \"system\"\naction = \"allow\"", func(r Rule) bool { return r.Group == GroupSystem }},
		{"group simulators", "group = \"simulators\"\naction = \"allow\"", func(r Rule) bool { return r.Group == GroupSimulators }},
		{"signed any", "signed = true\naction = \"allow\"", func(r Rule) bool { return r.Signed }},
		{"hide", "host = \"example.com\"\naction = \"hide\"", func(r Rule) bool { return r.Action == ActionHide }},
		{"notify", "host = \"example.com\"\naction = \"notify\"", func(r Rule) bool { return r.Action == ActionNotify }},
		{"port any word", "port = \"any\"\naction = \"deny\"", func(r Rule) bool { return r.Port.IsAny() }},
		{"protocol any word", "protocol = \"any\"\naction = \"deny\"", func(r Rule) bool { return !r.Protocol.Set }},
		{"protocol number", "protocol = 47\naction = \"deny\"", func(r Rule) bool { return r.Protocol == Protocol{Set: true, Number: 47} }},
		{"protocol number text", "protocol = \"47\"\naction = \"deny\"", func(r Rule) bool { return r.Protocol == Protocol{Set: true, Number: 47} }},
		{"protocol tcp as number", "protocol = 6\naction = \"deny\"", func(r Rule) bool { return r.Protocol == Protocol{Set: true, Number: ProtocolTCP} }},
		{"protocol icmp", "protocol = \"icmp\"\naction = \"deny\"", func(r Rule) bool { return r.Protocol == Protocol{Set: true, Number: ProtocolICMP} }},
		{"single port", "port = 22\naction = \"deny\"", func(r Rule) bool { return r.Port == Port{22, 22} }},
		{"single port text", "port = \"22\"\naction = \"deny\"", func(r Rule) bool { return r.Port == Port{22, 22} }},
		{"expires never", "expires = \"never\"\naction = \"deny\"", func(r Rule) bool { return r.Expires == Expiry{} }},
		{"enabled true", "enabled = true\naction = \"deny\"", func(r Rule) bool { return !r.Off }},
		{"defaults", "action = \"deny\"", func(r Rule) bool {
			return r == Rule{Action: ActionDeny}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Parse([]byte(ruleDoc(tc.body)))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(set.Rules) != 1 || !tc.check(set.Rules[0]) {
				t.Fatalf("unexpected rule: %+v", set.Rules)
			}
		})
	}
}

func TestParseEmptyAndModeOnly(t *testing.T) {
	for _, src := range []string{"", "\n", "# only a comment\n"} {
		set, err := Parse([]byte(src))
		if err != nil || len(set.Rules) != 0 || set.Mode != "" {
			t.Errorf("Parse(%q) = %+v, %v", src, set, err)
		}
	}
	set, err := Parse([]byte(`mode = "block-all"`))
	if err != nil || set.Mode != ModeBlockAll {
		t.Errorf("mode only: %+v, %v", set, err)
	}
}

func TestParseAllModes(t *testing.T) {
	for _, m := range []Mode{ModeSilentAllow, ModeSilentDeny, ModeAsk, ModeBlockAll} {
		set, err := Parse([]byte(`mode = "` + string(m) + `"`))
		if err != nil || set.Mode != m {
			t.Errorf("mode %q: %+v, %v", m, set, err)
		}
	}
}

func TestParseOriginDefaultsToLocal(t *testing.T) {
	set, err := Parse([]byte(ruleDoc(`action = "deny"`)))
	if err != nil || set.Rules[0].Origin != OriginLocal {
		t.Fatalf("Parse: %+v, %v", set, err)
	}
	managed, err := ParseAs([]byte(ruleDoc(`action = "deny"`)), OriginManaged)
	if err != nil || managed.Rules[0].Origin != OriginManaged {
		t.Fatalf("ParseAs: %+v, %v", managed, err)
	}
	if _, err := ParseAs(nil, Origin(9)); err == nil {
		t.Fatal("ParseAs accepted an unknown origin")
	}
}

type faultCase struct {
	name  string
	src   string
	rule  int // 1-based position in the file, 0 for the file itself
	field string
	msg   string
}

func TestParseFaults(t *testing.T) {
	cases := []faultCase{
		// file level
		{"unknown mode", `mode = "turbo"`, 0, "mode", "silent-allow, silent-deny, ask or block-all"},
		{"mode not text", `mode = 3`, 0, "mode", "text"},
		{"unknown top key", `colour = "red"`, 0, "colour", "unknown field"},
		{"rule is not a list", "[rule]\naction = \"deny\"", 0, "rule", "[[rule]]"},
		{"rule is a value", `rule = 5`, 0, "rule", "[[rule]]"},

		// type faults
		{"unknown rule key", ruleDoc("action = \"deny\"\ncolour = \"red\""), 1, "colour", "unknown field"},
		{"action not text", ruleDoc(`action = 5`), 1, "action", "text"},
		{"children not bool", ruleDoc("action = \"deny\"\nchildren = \"yes\""), 1, "children", "true or false"},
		{"enabled not bool", ruleDoc("action = \"deny\"\nenabled = 1"), 1, "enabled", "true or false"},
		{"date value", ruleDoc("action = \"deny\"\nnote = 2026-11-25"), 1, "note", "text"},

		// enums
		{"no action", ruleDoc(`host = "example.com"`), 1, "action", "required"},
		{"bad action", ruleDoc(`action = "permit"`), 1, "action", "allow, deny, ask, hide or notify"},
		{"bad direction", ruleDoc("action = \"deny\"\ndirection = \"sideways\""), 1, "direction", "out, in or any"},
		{"account by name", ruleDoc("action = \"deny\"\naccount = \"bob\""), 1, "account", "must be a user id"},
		{"account not in its short form", ruleDoc("action = \"deny\"\naccount = \"01000\""), 1, "account", "must be a user id"},
		{"account below zero", ruleDoc("action = \"deny\"\naccount = -1"), 1, "account", "must be a user id"},
		{"account that is none", ruleDoc("action = \"deny\"\naccount = 4294967295"), 1, "account", "must be a user id"},
		{"account and owner", ruleDoc("action = \"deny\"\naccount = \"1000\"\nowner = \"me\""), 1, "account", "not both"},
		{"bad owner", ruleDoc("action = \"deny\"\nowner = \"bob\""), 1, "owner", "me, system or anyone"},
		{"bad net", ruleDoc("action = \"deny\"\nnet = \"wan\""), 1, "net", "dns, local, broadcast, multicast or bonjour"},
		{"bad match", ruleDoc("action = \"deny\"\nhost = \"example.com\"\nmatch = \"fuzzy\""), 1, "match", "domain, exact, glob or regex"},
		{"match without host", ruleDoc("action = \"deny\"\nmatch = \"glob\""), 1, "match", "needs host"},
		{"bad group", ruleDoc("action = \"allow\"\ngroup = \"browsers\""), 1, "group", "system or simulators"},

		// port
		{"port zero", ruleDoc("action = \"deny\"\nport = 0"), 1, "port", "1 to 65535"},
		{"port too big", ruleDoc("action = \"deny\"\nport = 70000"), 1, "port", "1 to 65535"},
		{"port negative", ruleDoc("action = \"deny\"\nport = -1"), 1, "port", "1 to 65535"},
		{"port reversed", ruleDoc("action = \"deny\"\nport = \"9-3\""), 1, "port", "start"},
		{"port text", ruleDoc("action = \"deny\"\nport = \"abc\""), 1, "port", "a port"},
		{"port float", ruleDoc("action = \"deny\"\nport = 1.5"), 1, "port", "number or a range"},
		{"port bool", ruleDoc("action = \"deny\"\nport = true"), 1, "port", "number or a range"},
		{"port range zero", ruleDoc("action = \"deny\"\nport = \"0-10\""), 1, "port", "1 to 65535"},
		{"port with icmp", ruleDoc("action = \"deny\"\nprotocol = \"icmp\"\nport = 80"), 1, "port", "icmp"},

		// protocol
		{"unknown protocol", ruleDoc("action = \"deny\"\nprotocol = \"gre\""), 1, "protocol", "tcp, udp, icmp, any or a number"},
		{"protocol too big", ruleDoc("action = \"deny\"\nprotocol = 300"), 1, "protocol", "0 to 255"},
		{"protocol negative", ruleDoc("action = \"deny\"\nprotocol = -1"), 1, "protocol", "0 to 255"},
		{"protocol bool", ruleDoc("action = \"deny\"\nprotocol = true"), 1, "protocol", "name or a number"},

		// expiry
		{"span in a file", ruleDoc("action = \"deny\"\nexpires = \"5m\""), 1, "expires", "no start"},
		{"id with a space in a file", ruleDoc("action = \"deny\"\nid = \"a b\""), 1, "id", "letters, digits"},
		{"id too long", ruleDoc("action = \"deny\"\nid = \"" + strings.Repeat("a", 65) + "\""), 1, "id", "64"},
		{"id empty", ruleDoc("action = \"deny\"\nid = \"\""), 1, "id", "empty"},
		{"id twice", ruleDoc("action = \"deny\"\nid = \"x\"") + ruleDoc("action = \"deny\"\nid = \"x\""), 2, "id", "rule 1"},
		{"bad expires", ruleDoc("action = \"deny\"\nexpires = \"soon\""), 1, "expires", "never, quit, logout, restart"},
		{"expires bare number", ruleDoc("action = \"deny\"\nexpires = 5"), 1, "expires", "text"},

		// combinations
		{"program and group", ruleDoc("action = \"deny\"\nprogram = \"curl\"\ngroup = \"system\""), 1, "group", "program or group"},
		{"via without program", ruleDoc("action = \"deny\"\nvia = \"/usr/bin/ssh\""), 1, "via", "needs program"},
		{"via with wildcard program", ruleDoc("action = \"deny\"\nprogram = \"*\"\nvia = \"/usr/bin/ssh\""), 1, "via", "needs program"},
		{"children without program", ruleDoc("action = \"deny\"\nchildren = true"), 1, "children", "needs program"},
		{"children with via", ruleDoc("action = \"deny\"\nprogram = \"curl\"\nvia = \"/usr/bin/ssh\"\nchildren = true"), 1, "children", "via"},
		{"signed with program", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nsigned = true"), 1, "signed", "any program"},
		{"signed with group", ruleDoc("action = \"allow\"\ngroup = \"system\"\nsigned = true"), 1, "signed", "any program"},
		{"identity without program", ruleDoc("action = \"allow\"\nidentity = \"sha256:" + strings.Repeat("a", 64) + "\""), 1, "identity", "needs program"},
		{"identity with via", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nvia = \"/usr/bin/ssh\"\nidentity = \"sha256:" + strings.Repeat("a", 64) + "\""), 1, "identity", "via"},
		{"identity bad form", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nidentity = \"md5:abc\""), 1, "identity", "signer:"},
		{"identity short hash", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nidentity = \"sha256:abc\""), 1, "identity", "64"},
		{"identity non hex", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nidentity = \"sha256:" + strings.Repeat("z", 64) + "\""), 1, "identity", "hex"},
		{"identity empty signer", ruleDoc("action = \"allow\"\nprogram = \"curl\"\nidentity = \"signer:\""), 1, "identity", "signer:"},
		{"host and ip", ruleDoc("action = \"deny\"\nhost = \"example.com\"\nip = \"192.0.2.1\""), 1, "ip", "one of host, ip and net"},
		{"host and net", ruleDoc("action = \"deny\"\nhost = \"example.com\"\nnet = \"local\""), 1, "net", "one of host, ip and net"},
		{"filter is not supported yet", ruleDoc("action = \"deny\"\nfilter = \"tcp\""), 1, "filter", "not supported yet"},

		// hosts
		{"host with space", ruleDoc("action = \"deny\"\nhost = \"exa mple.com\""), 1, "host", "letters, digits"},
		{"host empty label", ruleDoc("action = \"deny\"\nhost = \"a..b\""), 1, "host", "empty label"},
		{"host trailing dot", ruleDoc("action = \"deny\"\nhost = \"example.com.\""), 1, "host", "empty label"},
		{"host long label", ruleDoc("action = \"deny\"\nhost = \"" + strings.Repeat("a", 64) + ".com\""), 1, "host", "63"},
		{"host too long", ruleDoc("action = \"deny\"\nhost = \"" + strings.Repeat("a.", 130) + "com\""), 1, "host", "253"},
		{"host non ASCII", ruleDoc("action = \"deny\"\nhost = \"例え.jp\""), 1, "host", "punycode"},
		{"host wildcard in the middle", ruleDoc("action = \"deny\"\nhost = \"a.*.com\""), 1, "host", "*."},
		{"host wildcard with exact", ruleDoc("action = \"deny\"\nhost = \"*.example.com\"\nmatch = \"exact\""), 1, "host", "glob"},
		{"host empty", ruleDoc("action = \"deny\"\nhost = \"\""), 1, "host", "empty"},
		{"glob bad char", ruleDoc("action = \"deny\"\nhost = \"a[b].com\"\nmatch = \"glob\""), 1, "host", "letters, digits"},
		{"glob too many stars", ruleDoc("action = \"deny\"\nhost = \"" + strings.Repeat("*a", 9) + "\"\nmatch = \"glob\""), 1, "host", "at most 8"},
		{"glob too long", ruleDoc("action = \"deny\"\nhost = \"" + strings.Repeat("a", 128) + "*\"\nmatch = \"glob\""), 1, "host", "at most 128 bytes"},
		{"regex broken", ruleDoc("action = \"deny\"\nhost = \"(\"\nmatch = \"regex\""), 1, "host", "regular expression"},
		{"regex too long", ruleDoc("action = \"deny\"\nhost = \"" + strings.Repeat("a", 257) + "\"\nmatch = \"regex\""), 1, "host", "256"},
		{"regex too big", ruleDoc("action = \"deny\"\nhost = \"a{600}\"\nmatch = \"regex\""), 1, "host", "too large"},
		{"regex nested repeat", ruleDoc("action = \"deny\"\nhost = \"(a{1000}){1000}\"\nmatch = \"regex\""), 1, "host", "regular expression"},

		// ip
		{"ip bad octet", ruleDoc("action = \"deny\"\nip = \"300.1.1.1\""), 1, "ip", "address"},
		{"ip bad prefix", ruleDoc("action = \"deny\"\nip = \"10.0.0.0/33\""), 1, "ip", "prefix"},
		{"ip host bits", ruleDoc("action = \"deny\"\nip = \"10.0.0.5/24\""), 1, "ip", "10.0.0.0/24"},
		{"ip range reversed", ruleDoc("action = \"deny\"\nip = \"10.0.0.9-10.0.0.1\""), 1, "ip", "start"},
		{"ip range mixed", ruleDoc("action = \"deny\"\nip = \"10.0.0.1-::1\""), 1, "ip", "same family"},
		{"ip zone", ruleDoc("action = \"deny\"\nip = \"fe80::1%eth0\""), 1, "ip", "zone"},
		{"ip text", ruleDoc("action = \"deny\"\nip = \"example\""), 1, "ip", "address"},
		{"ip empty", ruleDoc("action = \"deny\"\nip = \"\""), 1, "ip", "empty"},

		// programs and paths
		{"relative program path", ruleDoc("action = \"deny\"\nprogram = \"bin/curl\""), 1, "program", "absolute"},
		{"dot dot program path", ruleDoc("action = \"deny\"\nprogram = \"/usr/../bin/curl\""), 1, "program", ".."},
		{"dot dot windows path", ruleDoc("action = \"deny\"\nprogram = 'C:\\Tools\\..\\x.exe'"), 1, "program", ".."},
		{"program dot", ruleDoc("action = \"deny\"\nprogram = \"..\""), 1, "program", "program"},
		{"program control char", ruleDoc("action = \"deny\"\nprogram = \"a\\u0007b\""), 1, "program", "control"},
		{"program too long", ruleDoc("action = \"deny\"\nprogram = \"/" + strings.Repeat("a", 4097) + "\""), 1, "program", "4096"},
		{"program empty", ruleDoc("action = \"deny\"\nprogram = \"\""), 1, "program", "empty"},
		{"via path traversal", ruleDoc("action = \"deny\"\nprogram = \"curl\"\nvia = \"/usr/bin/../../x\""), 1, "via", ".."},

		// text fields
		{"profile with space", ruleDoc("action = \"deny\"\nprofile = \"has space\""), 1, "profile", "letters, digits"},
		{"profile too long", ruleDoc("action = \"deny\"\nprofile = \"" + strings.Repeat("a", 65) + "\""), 1, "profile", "64"},
		{"note newline", ruleDoc("action = \"deny\"\nnote = \"a\\nb\""), 1, "note", "control"},
		{"note too long", ruleDoc("action = \"deny\"\nnote = \"" + strings.Repeat("a", 1025) + "\""), 1, "note", "1024"},

		// the rule number is the position in the file
		{"third rule", ruleDoc(`action = "deny"`) + ruleDoc(`action = "deny"`) + ruleDoc(`action = "nope"`), 3, "action", "allow, deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src))
			wantFault(t, err, tc)
		})
	}
}

func wantFault(t *testing.T, err error, tc faultCase) {
	t.Helper()
	if err == nil {
		t.Fatal("Parse accepted the file")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error %v does not match ErrInvalid", err)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %T is not a *ValidationError: %v", err, err)
	}
	for _, f := range ve.Faults {
		if f.Rule == tc.rule && f.Field == tc.field && contains(f.Msg, tc.msg) {
			return
		}
	}
	t.Fatalf("no fault for rule %d field %q mentioning %q; got:\n%v", tc.rule, tc.field, tc.msg, err)
}

func TestParseReportsEveryFaultOnce(t *testing.T) {
	src := ruleDoc("action = \"permit\"\nport = 0") + ruleDoc(`action = "deny"`) + ruleDoc("action = \"deny\"\nowner = \"bob\"")
	_, err := Parse([]byte(src))
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %T: %v", err, err)
	}
	if len(ve.Faults) != 3 {
		t.Fatalf("got %d faults, want 3:\n%v", len(ve.Faults), err)
	}
	want := []string{"rule 1, port: ", "rule 1, action: ", "rule 3, owner: "}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != 3 {
		t.Fatalf("message has %d lines, want 3:\n%v", len(lines), err)
	}
	for i, w := range want {
		if !strings.HasPrefix(lines[i], w) {
			t.Errorf("line %d = %q, want prefix %q", i, lines[i], w)
		}
	}
}

func TestFileLevelFaultMessage(t *testing.T) {
	_, err := Parse([]byte(`mode = "turbo"`))
	if err == nil || !strings.HasPrefix(err.Error(), "mode: ") {
		t.Fatalf("error = %v, want it to start with %q", err, "mode: ")
	}
}

func TestParseFaultsAreCapped(t *testing.T) {
	src := strings.Repeat("[[rule]]\n", 500)
	_, err := Parse([]byte(src))
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %T: %v", err, err)
	}
	if len(ve.Faults) > MaxFaults+1 {
		t.Fatalf("%d faults, want at most %d", len(ve.Faults), MaxFaults+1)
	}
	if !contains(err.Error(), "more faults") {
		t.Fatalf("no note that the list was cut: %v", err)
	}
}

func TestParseSyntaxError(t *testing.T) {
	_, err := Parse([]byte("mode = \"ask\"\nthis is not toml\n"))
	if err == nil {
		t.Fatal("Parse accepted broken TOML")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error %v does not match ErrInvalid", err)
	}
	var se *SyntaxError
	if !errors.As(err, &se) || se.Line != 2 {
		t.Fatalf("error = %#v, want a SyntaxError on line 2", err)
	}
}

func TestParseRefusesDuplicateKeys(t *testing.T) {
	_, err := Parse([]byte(ruleDoc("action = \"deny\"\naction = \"allow\"")))
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate key: %v", err)
	}
}

func TestParseTooLarge(t *testing.T) {
	data := make([]byte, MaxFileBytes+1)
	for i := range data {
		data[i] = '#'
	}
	_, err := Parse(data)
	if !errors.Is(err, ErrTooLarge) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("error = %v, want ErrTooLarge and ErrInvalid", err)
	}
}

func TestParseTooManyRules(t *testing.T) {
	src := strings.Repeat("[[rule]]\naction=\"deny\"\n", MaxRules+1)
	_, err := Parse([]byte(src))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if !contains(err.Error(), "20000") {
		t.Fatalf("message does not name the limit: %v", err)
	}
}

func TestParseTooManyRegexRules(t *testing.T) {
	one := "[[rule]]\naction=\"deny\"\nhost=\"a+\"\nmatch=\"regex\"\n"
	if _, err := Parse([]byte(strings.Repeat(one, MaxRegexRules))); err != nil {
		t.Fatalf("exactly %d regex rules refused: %v", MaxRegexRules, err)
	}
	_, err := Parse([]byte(strings.Repeat(one, MaxRegexRules+1)))
	if !errors.Is(err, ErrInvalid) || !contains(err.Error(), "regular expression") {
		t.Fatalf("error = %v", err)
	}
}

// The count of regular expression rules is checked before an expression is
// compiled: the rule past the count is refused for the count alone, and its
// expression, broken here, is never compiled.
func TestParseCountsRegexRulesBeforeCompiling(t *testing.T) {
	one := "[[rule]]\naction=\"deny\"\nhost=\"a+\"\nmatch=\"regex\"\n"
	broken := "[[rule]]\naction=\"deny\"\nhost=\"(\"\nmatch=\"regex\"\n"
	_, err := Parse([]byte(strings.Repeat(one, 64) + broken))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Faults) != 1 || ve.Faults[0].Rule != 65 ||
		!contains(ve.Faults[0].Msg, "more than 64 rules use a regular expression") {
		t.Fatalf("error = %v, want only the count, on rule 65", err)
	}
}

// Glob rules have a count and a length limit, like regular expressions: each
// one is tried against every connection.
func TestParseTooManyGlobRules(t *testing.T) {
	one := "[[rule]]\naction=\"deny\"\nhost=\"*.a\"\nmatch=\"glob\"\n"
	if _, err := Parse([]byte(strings.Repeat(one, 256))); err != nil {
		t.Fatalf("256 glob rules refused: %v", err)
	}
	_, err := Parse([]byte(strings.Repeat(one, 257)))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Faults) != 1 || ve.Faults[0].Rule != 257 ||
		!contains(ve.Faults[0].Msg, "more than 256 rules use a glob") {
		t.Fatalf("error = %v, want the count, on rule 257", err)
	}
}

// wantGuard checks that the guard in front of the TOML library refused the
// file with its own error. Without the guard the same files still fail, as a
// TOML syntax error or as an unknown field, so ErrInvalid alone proves nothing.
func wantGuard(t *testing.T, err error, msg string) {
	t.Helper()
	var le *LimitError
	if !errors.Is(err, ErrTooLarge) || !errors.As(err, &le) || !contains(le.Msg, msg) {
		t.Fatalf("error = %v, want the guard's own error naming %q", err, msg)
	}
}

// The TOML library stores the whole path of every key: its table, the inline
// tables it sits in and its own parts. The guard bounds that path in parts and
// in bytes, in every form a key can take. Each file here passes the guard if
// the guard stops counting one form of key.
func TestParseRefusesLongKeys(t *testing.T) {
	nine := "a.b.c.d.e.f.g.h.i"
	cases := []struct {
		name, src, msg string
	}{
		{"dotted key", nine + " = 1\n", "key, counted with its table, has more than 8 parts"},
		{"spaces around the dots", "a . b\t. c . d . e . f . g . h . i = 1\n", "more than 8 parts"},
		{"quoted and mixed parts", "a.\"b\".'c'.d.\"e f\".g.'h.h'.i.j = 1\n", "more than 8 parts"},
		{"dotted key in an inline table", "x = {a.b.c.d.e.f.g.h = 1}\n", "more than 8 parts"},
		{"inline tables in inline tables", "a = {b = {c = {d = {e = {f = {g = {h = {i = 1}}}}}}}}\n", "more than 8 parts"},
		{"inline table in an array", "a = [{b.c.d.e.f.g.h.i = 1}]\n", "more than 8 parts"},
		{"inline table in arrays of arrays", "a = [[{b.c.d.e.f.g.h.i = 1}]]\n", "more than 8 parts"},
		{"key below a dotted table name", "[a.b.c.d.e]\nf.g.h.i = 1\n", "more than 8 parts"},
		{"key below an array of tables", "[[a.b.c.d.e]]\nf.g.h.i = 1\n", "more than 8 parts"},
		{"dotted table name", "[" + nine + "]\n", "table name has more than 8 parts"},
		{"dotted array of tables name", "[[" + nine + "]]\n", "table name has more than 8 parts"},
		{"quoted table name parts", "[ a . \"b\" . 'c' . d.e.f.g.h.i ]\n", "table name has more than 8 parts"},
		{"long key", strings.Repeat("k", 129) + " = 1\n", "key, counted with its table, is longer than 128 bytes"},
		{"long quoted key", "\"" + strings.Repeat("k", 127) + "\" = 1\n", "longer than 128 bytes"},
		{"long literal key", "'" + strings.Repeat("k", 127) + "' = 1\n", "longer than 128 bytes"},
		{"long key below a long table name", "[" + strings.Repeat("t", 100) + "]\n" + strings.Repeat("k", 29) + " = 1\n", "longer than 128 bytes"},
		{"long key in an inline table", "x = {" + strings.Repeat("k", 128) + " = 1}\n", "longer than 128 bytes"},
		{"long table name", "[" + strings.Repeat("t", 129) + "]\n", "table name is longer than 128 bytes"},
		{"long table name after a byte order mark", "\xef\xbb\xbf[" + strings.Repeat("t", 129) + "]\n", "table name is longer than 128 bytes"},
		{"long table name after a rule", ruleDoc(`action = "deny"`) + "[" + strings.Repeat("t", 129) + "]\n", "table name is longer than 128 bytes"},
		{"long key after a multi-line string", "a = \"\"\"\nx\n\"\"\"\n" + strings.Repeat("k", 129) + " = 1\n", "longer than 128 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src))
			wantGuard(t, err, tc.msg)
		})
	}
}

// A key at the limits passes the guard and is then refused as an unknown
// field. Dots inside a quoted part do not separate parts.
func TestParseKeysAtTheLimitsPassTheGuard(t *testing.T) {
	for name, src := range map[string]string{
		"eight parts":            "a.b.c.d.e.f.g.h = 1\n",
		"eight parts with table": "[a.b.c.d]\ne.f.g.h = 1\n",
		"128 bytes":              strings.Repeat("k", 128) + " = 1\n",
		"128 bytes with table":   "[" + strings.Repeat("t", 100) + "]\n" + strings.Repeat("k", 28) + " = 1\n",
		"dots inside quotes":     "\"a.b.c.d.e.f.g.h.i\" = 1\n",
		"dots inside a value":    "a = \"b.c.d.e.f.g.h.i.j\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(src))
			var ve *ValidationError
			if !errors.As(err, &ve) || !contains(err.Error(), "unknown field") {
				t.Fatalf("error = %v, want an unknown field, not the guard", err)
			}
		})
	}
}

// The guard names the line of the key it refuses.
func TestParseLongKeyNamesItsLine(t *testing.T) {
	src := ruleDoc(`action = "deny"`) + "a.b.c.d.e.f.g.h.i = 1\n"
	_, err := Parse([]byte(src))
	var le *LimitError
	if !errors.As(err, &le) || le.Line != 3 || !strings.HasPrefix(err.Error(), "line 3: ") {
		t.Fatalf("error = %#v, want a limit on line 3", err)
	}
}

// Deep nesting must be refused by the guard before the TOML library recurses
// on it. The inputs are small on purpose: they stay harmless when the guard is
// switched off to see these tests fail.
func TestParseRefusesDeepNesting(t *testing.T) {
	over := maxNesting + 1
	for name, src := range map[string]string{
		"arrays":                    "a = " + strings.Repeat("[", over) + strings.Repeat("]", over) + "\n",
		"an inline table in arrays": "a = " + strings.Repeat("[", maxNesting) + "{}" + strings.Repeat("]", maxNesting) + "\n",
		"unclosed":                  strings.Repeat("[", 1000),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(src))
			wantGuard(t, err, "nest deeper than 8")
		})
	}
}

// TOML lets a multi-line string close with up to two more quotes. The guard
// must close it the same way, or the brackets after it go uncounted: a guard
// that closes the string early reads the extra quote as the start of another
// string and skips the brackets.
func TestParseRefusesNestingBehindExtraQuotes(t *testing.T) {
	deep := strings.Repeat("[", maxNesting+1)
	for name, src := range map[string]string{
		"basic, one extra quote":    "x = [\"\"\"a\"\"\"\", " + deep,
		"basic, two extra quotes":   "x = [\"\"\"a\"\"\"\"\", " + deep,
		"literal, one extra quote":  "x = ['''a'''', " + deep,
		"literal, two extra quotes": "x = ['''a''''', " + deep,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(src))
			wantGuard(t, err, "nest deeper than 8")
		})
	}
}

// BenchmarkParseLongKeys measures a long dotted key, a long table name
// followed by many keys, and a file whose keys are as long as the guard lets
// them be, at three file sizes. The TOML library stores the whole path of
// every key, so without a bound on keys its work grows with the square of the
// file; with the bound it grows in step with the file.
func BenchmarkParseLongKeys(b *testing.B) {
	keys := func(head string, size int) string {
		var s strings.Builder
		s.WriteString(head)
		for i := 0; s.Len() < size; i++ {
			fmt.Fprintf(&s, "k%d = 1\n", i)
		}
		return s.String()
	}
	for _, size := range []int{1 << 10, 2 << 10, 4 << 10} {
		for name, src := range map[string]string{
			"dotted key":         strings.Repeat("a.", size/2) + "a = 1\n",
			"long table name":    keys("["+strings.Repeat("a", size/2)+"]\n", size),
			"keys at the limits": keys("["+strings.Repeat("a", 120)+"]\n", size),
		} {
			b.Run(fmt.Sprintf("%s/%dKB", name, size>>10), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					_, _ = Parse([]byte(src))
				}
			})
		}
	}
}

func TestParseKeepsStringsThatCloseWithExtraQuotes(t *testing.T) {
	src := ruleDoc("action = \"deny\"\nnote = \"\"\"a\"\"\"\"") + ruleDoc("action = \"deny\"\nnote = \"\"\"a\"\"\"\"\"") +
		ruleDoc("action = \"deny\"\nnote = '''a''''")
	set, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := []string{set.Rules[0].Note, set.Rules[1].Note, set.Rules[2].Note}; got[0] != `a"` || got[1] != `a""` || got[2] != `a'` {
		t.Fatalf("notes = %q", got)
	}
}

// Brackets inside strings and comments are not nesting.
func TestParseAllowsBracketsInStringsAndComments(t *testing.T) {
	br := strings.Repeat("[", 200)
	src := "# " + br + "\n" + ruleDoc("action = \"deny\"\nnote = \""+br+"\" # "+br+"\n") +
		"[[rule]]\naction = \"deny\"\nnote = '" + br + "'\n" +
		"[[rule]]\naction = \"deny\"\nnote = \"\"\"" + br + "\"\"\"\n"
	set, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(set.Rules) != 3 {
		t.Fatalf("got %d rules", len(set.Rules))
	}
}

func TestParseRegexCannotBlowUp(t *testing.T) {
	set, err := Parse([]byte(ruleDoc("action = \"deny\"\nhost = \"(a+)+$\"\nmatch = \"regex\"")))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	m, err := NewMatcher(set)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	c := Connection{Direction: DirectionOut, Host: strings.Repeat("a", 252) + "!"}
	start := time.Now()
	if d := m.Match(Query{}, c); d.Matched {
		t.Fatal("matched")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("match took %v", time.Since(start))
	}
}

func TestValidateStructFaults(t *testing.T) {
	cases := []struct {
		name  string
		set   Set
		field string
		msg   string
	}{
		{"unknown action value", Set{Rules: []Rule{{Action: Action(99)}}}, "action", "unknown"},
		{"zero action", Set{Rules: []Rule{{}}}, "action", "required"},
		{"unknown direction value", Set{Rules: []Rule{{Action: ActionDeny, Direction: Direction(9)}}}, "direction", "unknown"},
		{"unknown owner value", Set{Rules: []Rule{{Action: ActionDeny, Owner: Owner(9)}}}, "owner", "unknown"},
		{"unknown net value", Set{Rules: []Rule{{Action: ActionDeny, Net: NetClass(99)}}}, "net", "unknown"},
		{"unknown match value", Set{Rules: []Rule{{Action: ActionDeny, Host: "a.com", Match: HostMatch(9)}}}, "match", "unknown"},
		{"unknown origin value", Set{Rules: []Rule{{Action: ActionDeny, Origin: Origin(9)}}}, "origin", "unknown"},
		{"unknown expiry kind", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiryKind(9)}}}}, "expires", "unknown"},
		{"a span has no start", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresAfter, Span: time.Minute}}}}, "expires", "no start"},
		{"end time not set", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresAt}}}}, "expires", "end time"},
		{"end time not in UTC", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresAt, End: time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("x", 3600))}}}}, "expires", "UTC"},
		{"end time with a fraction", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresAt, End: time.Date(2026, 1, 1, 0, 0, 0, 5, time.UTC)}}}}, "expires", "whole seconds"},
		{"end time on a rule that ends otherwise", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresOnQuit, End: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}}}, "expires", "end time"},
		{"id with a space", Set{Rules: []Rule{{Action: ActionDeny, ID: "a b"}}}, "id", "letters, digits"},
		{"duplicate id", Set{Rules: []Rule{{Action: ActionDeny, ID: "a"}, {Action: ActionAllow, ID: "a"}}}, "id", "rule 1"},
		{"span with a kind that has none", Set{Rules: []Rule{{Action: ActionDeny, Expires: Expiry{Kind: ExpiresOnQuit, Span: time.Minute}}}}, "expires", "span"},
		{"port start above end", Set{Rules: []Rule{{Action: ActionDeny, Port: Port{Lo: 9, Hi: 3}}}}, "port", "start"},
		{"port only end", Set{Rules: []Rule{{Action: ActionDeny, Port: Port{Hi: 3}}}}, "port", "1 to 65535"},
		{"unknown mode value", Set{Mode: Mode("x")}, "mode", "silent-allow"},
		{"program with a NUL byte", Set{Rules: []Rule{{Action: ActionDeny, Program: "a\x00b"}}}, "program", "control"},
		{"program that is not UTF-8", Set{Rules: []Rule{{Action: ActionDeny, Program: "a\xffb"}}}, "program", "UTF-8"},
		{"rule with a Windows path", Set{Rules: []Rule{{Action: ActionDeny, Program: `C:\Tools\x.exe`}}}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.set.Validate()
			if tc.field == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Validate accepted the set")
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error %T: %v", err, err)
			}
			for _, f := range ve.Faults {
				if f.Field == tc.field && contains(f.Msg, tc.msg) {
					return
				}
			}
			t.Fatalf("no fault for field %q mentioning %q: %v", tc.field, tc.msg, err)
		})
	}
}

func TestValidationErrorWorksWithErrorsAs(t *testing.T) {
	_, err := Parse([]byte(ruleDoc(`action = "nope"`)))
	var fe FieldError
	if !errors.As(err, &fe) {
		t.Fatalf("errors.As did not find a FieldError in %v", err)
	}
	if fe.Rule != 1 || fe.Field != "action" {
		t.Fatalf("FieldError = %+v", fe)
	}
}

func TestParseWindowsProgramPath(t *testing.T) {
	for _, p := range []string{`C:\Program Files\Tool\tool.exe`, `c:/tools/tool.exe`, `\\server\share\tool.exe`} {
		src := ruleDoc("action = \"deny\"\nprogram = '" + p + "'")
		if _, err := Parse([]byte(src)); err != nil {
			t.Errorf("program %q refused: %v", p, err)
		}
	}
}

// A filter rule would never fire until the engine can read packets, so it is
// refused everywhere a rule goes in, not accepted and ignored.
func TestFilterIsRefused(t *testing.T) {
	set := Set{Rules: []Rule{{Action: ActionDeny, Filter: "tcp and dst port 80"}}}
	for name, err := range map[string]error{
		"Validate": set.Validate(),
		"Marshal":  func() error { _, err := Marshal(set); return err }(),
		"NewMatcher": func() error {
			_, err := NewMatcher(set)
			return err
		}(),
	} {
		var ve *ValidationError
		if !errors.As(err, &ve) || len(ve.Faults) != 1 || ve.Faults[0].Field != "filter" || !contains(ve.Faults[0].Msg, "not supported yet") {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
