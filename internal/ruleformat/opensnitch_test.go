package ruleformat

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
)

// osJSON is one rule file: name, action, precedence and operator.
func osJSON(name, action string, precedence bool, operator string) string {
	return fmt.Sprintf(`{"created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z", "name": %q, "enabled": true,
	  "precedence": %v, "action": %q, "duration": "always", "operator": %s}`, name, precedence, action, operator)
}

func osSimple(operand, data string) string {
	return fmt.Sprintf(`{"type": "simple", "operand": %q, "sensitive": false, "data": %q, "list": null}`, operand, data)
}

func osRegexp(operand, data string) string {
	return fmt.Sprintf(`{"type": "regexp", "operand": %q, "sensitive": false, "data": %q}`, operand, data)
}

func osList(items ...string) string {
	return `{"type": "list", "operand": "list", "list": [` + strings.Join(items, ",") + `]}`
}

// Each operator gives rules that match what it matches, and no more.
func TestOpenSnitchOperators(t *testing.T) {
	type m = map[string]string
	for _, tt := range []struct {
		name, operator string
		want           []m
	}{
		{"always", osSimple("true", ""), []m{{}}},
		{"program", osSimple("process.path", "/usr/bin/curl"), []m{{"program": "/usr/bin/curl"}}},
		{"account", osSimple("user.id", "1000"), []m{{"account": "1000"}}},
		{"host", osSimple("dest.host", "www.example.com"), []m{{"host": "www.example.com", "match": "exact"}}},
		{"address", osSimple("dest.ip", "192.0.2.1"), []m{{"ip": "192.0.2.1"}}},
		{"port", osSimple("dest.port", "443"), []m{{"port": "443"}}},
		{"network", `{"type": "network", "operand": "dest.network", "data": "127.0.0.1/8", "sensitive": false, "list": []}`, []m{{"ip": "127.0.0.0/8"}}},
		{"part of a host", osRegexp("dest.host", "google-?analytics"), []m{{"host": ".*(?:google-?analytics).*", "match": "regex"}}},
		{"hosts by name", osRegexp("dest.host", `^(a\.example|b\.example)$`), []m{{"host": "a.example", "match": "exact"}, {"host": "b.example", "match": "exact"}}},
		{"an open dot is a pattern", osRegexp("dest.host", `^a.example$`), []m{{"host": ".*(?:^a.example$).*", "match": "regex"}}},
		{"protocol of IPv4", osSimple("protocol", "TCP"), []m{{"protocol": "tcp", "ip": "0.0.0.0/0"}}},
		{"protocol of IPv6", osSimple("protocol", "udp6"), []m{{"protocol": "udp", "ip": "::/0"}}},
		{"ICMP of IPv6", osSimple("protocol", "ICMP6"), []m{{"protocol": "58", "ip": "::/0"}}},
		{"protocol with an address", osList(osSimple("protocol", "tcp"), osSimple("dest.ip", "192.0.2.1")), []m{{"protocol": "tcp", "ip": "192.0.2.1"}}},
		{"all of a list", osList(osSimple("process.path", "/usr/bin/curl"), osSimple("dest.port", "23"), osSimple("user.id", "0")),
			[]m{{"program": "/usr/bin/curl", "port": "23", "account": "0"}}},
		{"each choice of a list", osList(osRegexp("process.path", "^(/usr/bin/a|/usr/bin/b)$"), osRegexp("dest.port", "^(53|123)$")), []m{
			{"program": "/usr/bin/a", "port": "53"}, {"program": "/usr/bin/a", "port": "123"},
			{"program": "/usr/bin/b", "port": "53"}, {"program": "/usr/bin/b", "port": "123"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := mustRead(t, OpenSnitch, osJSON("r", "allow", false, tt.operator))
			for _, w := range tt.want {
				w["action"], w["direction"], w["note"] = "allow", "outgoing", "r"
			}
			if len(got.Skipped) != 0 || !reflect.DeepEqual(fields(got), tt.want) {
				t.Errorf("rules\n got %v\nwant %v\nskipped %s", fields(got), tt.want, skipped(got))
			}
		})
	}
}

// What zoyya cannot hold as it was meant is skipped and named, with the
// name of the rule. A value that would clear a field, and so match
// everything, is among it.
func TestOpenSnitchSkips(t *testing.T) {
	good := osJSON("good", "allow", false, osSimple("dest.port", "1"))
	op := osSimple("dest.port", "443")
	rule := func(old, new string) string { return strings.Replace(osJSON("r", "allow", false, op), old, new, 1) }
	with := func(operator string) string { return osJSON("r", "allow", false, operator) }
	for _, tt := range []struct{ name, file, why string }{
		{"key", rule(`"enabled"`, `"until": 1, "enabled"`), `key "until" is not known`},
		{"operator key", with(`{"type": "simple", "operand": "dest.port", "data": "1", "not": true}`), `key "not" of its operator`},
		{"action", rule(`"allow"`, `"ask"`), `action "ask" is not known`},
		{"temporary", rule(`"always"`, `"12h"`), `duration "12h"`},
		{"once", rule(`"always"`, `"once"`), `duration "once"`},
		{"enabled", rule(`"enabled": true`, `"enabled": "yes"`), "enabled is not"},
		{"no enabled", rule(`"enabled": true,`, ``), "enabled is not"},
		{"precedence", rule(`"precedence": false`, `"precedence": 1`), "precedence is not"},
		{"no operator", rule(op, "null"), "its operator is not an object"},
		{"command line", with(osSimple("process.command", "curl a.example")), `do not read "process.command"`},
		{"parent", with(osSimple("process.parent.path", "/bin/sh")), `do not read "process.parent.path"`},
		{"environment", with(osSimple("process.env.HOME", "/")), `do not read "process.env.HOME"`},
		{"checksum", with(osSimple("process.hash.md5", "00")), `do not read "process.hash.md5"`},
		{"user name", with(osSimple("user.name", "ann")), `do not read "user.name"`},
		{"source", with(osSimple("source.port", "1")), `do not read "source.port"`},
		{"interface", with(osSimple("iface.out", "eth0")), `do not read "iface.out"`},
		{"in a list", with(osList(op, osSimple("process.id", "7"))), `do not read "process.id"`},
		{"block list", with(`{"type": "lists", "operand": "lists.domains", "data": "/lists"}`), `type "lists"`},
		{"range", with(`{"type": "range", "operand": "dest.port", "data": "1-9"}`), `type "range"`},
		{"named network", with(`{"type": "network", "operand": "dest.network", "data": "LAN"}`), `network "LAN"`},
		{"program pattern", with(osRegexp("process.path", "^/tmp/.*")), "not a plain list"},
		{"port pattern", with(osRegexp("dest.port", "53")), "not a plain list"},
		{"open list", with(osRegexp("dest.port", "^53|80$")), "not a plain list"},
		{"broken pattern", with(osRegexp("dest.host", "a)|(b")), "not valid"},
		{"upper and lower case", with(`{"type": "simple", "operand": "dest.host", "sensitive": true, "data": "a.example"}`), "upper from lower"},
		{"empty port", with(osSimple("dest.port", "")), "has no data"},
		{"any port", with(osSimple("dest.port", "any")), `port "any"`},
		{"port range", with(osSimple("dest.port", "1-9")), `port "1-9"`},
		{"any host", with(osSimple("dest.host", "*")), `host "*"`},
		{"any program", with(osSimple("process.path", "*")), "not a full path"},
		{"any protocol", with(osSimple("protocol", "any")), `protocol "any"`},
		{"any account", with(osSimple("user.id", "-1")), "account"},
		{"empty list", with(osList()), "its list is empty"},
		{"list with data", with(`{"type": "list", "operand": "list", "data": "x", "list": [` + op + `]}`), "a list with data"},
		{"list in a list", with(osList(osList(op))), "a list inside"},
		{"twice", with(osList(op, op)), `names "dest.port" twice`},
		{"two destinations", with(osList(osSimple("dest.ip", "192.0.2.1"), osSimple("dest.host", "a.example"))), "only one of host, ip"},
		{"two ranges", with(osList(osSimple("dest.ip", "192.0.2.1"), `{"type": "network", "operand": "dest.network", "data": "10.0.0.0/8"}`)), "more than one ip"},
		{"protocol and host", with(osList(osSimple("protocol", "tcp"), osSimple("dest.host", "a.example"))), "IPv4 alone"},
		{"two IP versions", with(osList(osSimple("protocol", "tcp6"), osSimple("dest.ip", "192.0.2.1"))), "two IP versions"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := mustRead(t, OpenSnitch, good+"\n"+tt.file)
			if len(got.Rules) != 1 || got.Rules[0].Fields["note"] != "good" {
				t.Fatalf("rules %v, want only the good one", fields(got))
			}
			if s := skipped(got); !strings.Contains(s, `rule 2 ("r")`) || !strings.Contains(s, tt.why) {
				t.Errorf("skipped %q, want rule 2 and %q", s, tt.why)
			}
		})
	}
}

// Files joined one after another and an array read the same. A rule that is
// off comes in off, its name and description become the note.
func TestOpenSnitchFiles(t *testing.T) {
	a := osJSON("000-a", "reject", false, osSimple("dest.port", "25"))
	b := strings.Replace(osJSON("001-b", "allow", true, osSimple("dest.port", "22")), `"enabled": true`, `"description": "two\nlines", "nolog": true, "enabled": false`, 1)
	want := []map[string]string{
		{"port": "25", "action": "deny", "priority": "true", "direction": "outgoing", "note": "000-a"},
		{"port": "22", "action": "allow", "priority": "true", "direction": "outgoing", "note": "001-b: two lines", "off": "true"},
	}
	for _, file := range []string{a + "\n" + b, a + b, "[" + a + "," + b + "]"} {
		if got := mustRead(t, OpenSnitch, file); !reflect.DeepEqual(fields(got), want) || len(got.Skipped) != 0 {
			t.Errorf("rules\n got %v\nwant %v\nskipped %s", fields(got), want, skipped(got))
		}
	}
	long := mustRead(t, OpenSnitch, osJSON(strings.Repeat("é", 600), "deny", false, osSimple("dest.port", "1")))
	if n := long.Rules[0].Fields["note"]; len(n) != maxOSNote {
		t.Errorf("a note of %d bytes, want %d", len(n), maxOSNote)
	}
	odd := mustRead(t, OpenSnitch, osJSON("a"+strings.Repeat("é", 600), "deny", false, osSimple("dest.port", "1")))
	if n := odd.Rules[0].Fields["note"]; len(n) != maxOSNote-1 {
		t.Errorf("a note cut inside a letter has %d bytes, want %d", len(n), maxOSNote-1)
	}
}

// No connection the first format denies is allowed after the import: a deny
// wins over an allow without precedence however specific that is, and an
// allow with precedence that would win over an earlier deny is left out.
func TestOpenSnitchKeepsWhatADenyHolds(t *testing.T) {
	curl := osSimple("process.path", "/usr/bin/curl")
	host := osSimple("dest.host", "a.example")
	for _, tt := range []struct {
		name string
		file string
		want rules.Action // for curl to a.example
		skip string
	}{
		{"deny over a narrower allow", osJSON("0", "allow", false, osList(curl, host)) + osJSON("1", "deny", false, curl), rules.ActionDeny, ""},
		{"first allow with precedence", osJSON("0", "allow", true, osList(curl, host)) + osJSON("1", "deny", false, curl), rules.ActionAllow, ""},
		{"later allow with precedence, narrower", osJSON("1", "allow", true, osList(curl, host)) + osJSON("0", "deny", false, curl), rules.ActionDeny, `the deny rule "0"`},
		{"later allow with precedence, wider", osJSON("1", "allow", true, curl) + osJSON("0", "deny", false, osList(curl, host)), rules.ActionDeny, ""},
		{"later by either case", osJSON("a", "allow", true, osList(curl, host)) + osJSON("B", "deny", false, curl), rules.ActionDeny, `the deny rule "B"`},
		{"later, of another program", osJSON("1", "allow", true, osList(curl, host)) + osJSON("0", "deny", false, osSimple("process.path", "/usr/bin/nc")), rules.ActionAllow, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := mustRead(t, OpenSnitch, tt.file)
			if s := skipped(got); (s == "") != (tt.skip == "") || !strings.Contains(s, tt.skip) {
				t.Errorf("skipped %q, want %q", s, tt.skip)
			}
			var set rules.Set
			for _, f := range fields(got) {
				r, err := rules.ApplyFields(rules.Rule{}, f, now)
				if err != nil {
					t.Fatal(err)
				}
				set.Rules = append(set.Rules, r)
			}
			m, err := rules.NewMatcher(set)
			if err != nil {
				t.Fatal(err)
			}
			d := m.Match(rules.Query{Now: now}, rules.Connection{Direction: rules.DirectionOut, Host: "a.example", Port: 443,
				Protocol: rules.ProtocolTCP, Program: rules.Program{Path: "/usr/bin/curl", NoID: true}, ParentsKnown: true})
			if d.Verdict != tt.want {
				t.Errorf("verdict %v, want %v", d.Verdict, tt.want)
			}
		})
	}
}

// One small rule may not stand for more rules than a file may hold.
func TestOpenSnitchBoundsTheChoices(t *testing.T) {
	list := func(from int) string {
		v := make([]string, 200)
		for i := range v {
			v[i] = fmt.Sprint(from + i)
		}
		return "^(" + strings.Join(v, "|") + ")$"
	}
	big := osJSON("big", "allow", false, osList(osRegexp("dest.port", list(1)), osRegexp("user.id", list(1000))))
	got := mustRead(t, OpenSnitch, osJSON("good", "deny", false, osSimple("dest.port", "1"))+big)
	if len(got.Rules) != 1 || !strings.Contains(skipped(got), "more than 20000 rules") {
		t.Errorf("%d rules, skipped %q", len(got.Rules), skipped(got))
	}
	half := osJSON("half", "deny", false, osList(osRegexp("dest.port", list(1)), osRegexp("user.id", list(1000)[:len("^(1000")]+")$")))
	many := strings.Repeat(half, rules.MaxRules/200+1)
	if _, err := Read(OpenSnitch, []byte(many), now); !errors.Is(err, ErrTooLarge) {
		t.Errorf("more rules than a file holds: %v", err)
	}
}

func FuzzReadOpenSnitch(f *testing.F) {
	f.Add([]byte(osJSON("a", "deny", false, osSimple("dest.host", "a.example"))))
	f.Add([]byte(osJSON("a", "allow", true, osRegexp("dest.port", "^(1|2)$")) + osJSON("0", "reject", false, osSimple("true", ""))))
	f.Add([]byte("[" + osJSON("a", "allow", false, osList(osSimple("protocol", "TCP6"), osSimple("user.id", "0"))) + "]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := Read(OpenSnitch, data, now); err == nil {
			checkResult(t, r)
		}
	})
}
