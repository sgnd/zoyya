package ruleformat

import (
	"errors"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

var now = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

func fields(r Result) []map[string]string {
	out := make([]map[string]string, 0, len(r.Rules))
	for _, e := range r.Rules {
		out = append(out, e.Fields)
	}
	return out
}

func skipped(r Result) string {
	var b strings.Builder
	for _, s := range r.Skipped {
		b.WriteString(s.From + ": " + s.Why + "\n")
	}
	return b.String()
}

func mustRead(t *testing.T, format, data string) Result {
	t.Helper()
	r, err := Read(format, []byte(data), now)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return r
}

// An export read back gives the same rules: what export writes, import takes.
func TestZoyyaRoundTrip(t *testing.T) {
	set := rules.Set{Rules: []rules.Rule{
		{ID: "r-00000001", Program: "/usr/bin/curl", Host: "example.com", Action: rules.ActionDeny},
		{Program: "/usr/bin/ssh", IP: "192.0.2.0/24", Port: rules.Port{Lo: 22, Hi: 22}, Action: rules.ActionAllow, Note: "work"},
		{Host: "ads.example", Match: rules.MatchExact, Action: rules.ActionDeny, Off: true, Priority: true},
		{Program: "/usr/bin/git", Action: rules.ActionAsk, Expires: rules.Expiry{Kind: rules.ExpiresAt, End: now.Add(time.Hour)}},
	}}
	data, err := Export(set.Rules)
	if err != nil {
		t.Fatal(err)
	}
	got := mustRead(t, Zoyya, string(data))
	if len(got.Skipped) != 0 || len(got.Rules) != len(set.Rules) {
		t.Fatalf("rules %v skipped %v", fields(got), got.Skipped)
	}
	for i, e := range got.Rules {
		f := maps.Clone(e.Fields)
		off := f["off"] == "true"
		delete(f, "off")
		r, err := rules.ApplyFields(rules.Rule{}, f, now)
		if err != nil {
			t.Fatalf("rule %d: %v", i+1, err)
		}
		r.Off = off
		want := set.Rules[i]
		want.ID = ""
		if !reflect.DeepEqual(r, want) {
			t.Errorf("rule %d: got %+v, want %+v", i+1, r, want)
		}
	}
}

// Export leaves out the origin and refuses a set that would not read back.
func TestExportRefusesAnInvalidRule(t *testing.T) {
	if _, err := Export([]rules.Rule{{Action: rules.ActionDeny, Port: rules.Port{Lo: 9, Hi: 1}}}); err == nil {
		t.Fatal("an invalid rule was exported")
	}
	data, err := Export([]rules.Rule{{Host: "a.example", Action: rules.ActionDeny, Origin: rules.OriginManaged}})
	if err != nil || strings.Contains(string(data), "managed") {
		t.Fatalf("export %q, %v", data, err)
	}
}

func TestLSRules(t *testing.T) {
	data := `{
	  "name": "Example list",
	  "description": "for the test",
	  "rules": [
	    {"action": "deny", "process": "/usr/bin/curl", "remote-hosts": ["a.example", "b.example"], "ports": "443", "protocol": "tcp"},
	    {"action": "allow", "process": "any", "remote-domains": "example.org", "notes": "ok"},
	    {"action": "deny", "process": "/usr/bin/nc", "remote-addresses": "192.0.2.0/24", "disabled": true, "priority": "high"},
	    {"action": "ask", "process": "/usr/bin/git", "remote": "local-net", "owner": "me"},
	    {"action": "deny", "process": "/usr/bin/x", "remote": "dns-servers", "direction": "outgoing"},
	    {"action": "allow", "process": "/usr/sbin/sshd", "direction": "incoming", "ports": "22"},
	    {"action": "deny", "process": "/usr/bin/y", "remote-hosts": "c.example", "lifetime": 3},
	    {"action": "allow", "process": "/usr/bin/z", "remote": "bpf"},
	    {"action": "maybe", "process": "/usr/bin/z", "remote": "any"},
	    {"action": "deny", "process": "/usr/bin/z", "remote-addresses": "10.0.0.9-10.0.0.1"}
	  ],
	  "denied-remote-domains": ["tracker.example"],
	  "denied-remote-hosts": "pixel.example",
	  "denied-remote-addresses": ["198.51.100.7"],
	  "denied-remote-notes": "from the list"
	}`
	got := mustRead(t, LSRules, data)
	want := []map[string]string{
		{"program": "/usr/bin/curl", "host": "a.example", "match": "exact", "port": "443", "protocol": "tcp", "action": "deny", "direction": "outgoing"},
		{"program": "/usr/bin/curl", "host": "b.example", "match": "exact", "port": "443", "protocol": "tcp", "action": "deny", "direction": "outgoing"},
		{"host": "example.org", "action": "allow", "note": "ok", "direction": "outgoing"},
		{"program": "/usr/bin/nc", "ip": "192.0.2.0/24", "action": "deny", "off": "true", "priority": "true", "direction": "outgoing"},
		{"program": "/usr/bin/git", "net": "local", "action": "ask", "owner": "me", "direction": "outgoing"},
		{"program": "/usr/bin/x", "net": "dns", "action": "deny", "direction": "outgoing"},
		{"host": "tracker.example", "action": "deny", "note": "from the list", "direction": "outgoing"},
		{"host": "pixel.example", "match": "exact", "action": "deny", "note": "from the list", "direction": "outgoing"},
		{"ip": "198.51.100.7", "action": "deny", "note": "from the list", "direction": "outgoing"},
	}
	if !reflect.DeepEqual(fields(got), want) {
		t.Errorf("rules\n got %v\nwant %v", fields(got), want)
	}
	// What zoyya cannot hold as it was meant is skipped and named; it is
	// never widened into a rule that matches more.
	s := skipped(got)
	for _, w := range []string{
		"rule 6: incoming connections: Coming soon",
		`rule 7: key "lifetime" is not known`,
		`rule 8: remote "bpf" is not known`,
		`rule 9: action "maybe" is not known`,
		"rule 10: ip",
	} {
		if !strings.Contains(s, w) {
			t.Errorf("skipped %q; want %q", s, w)
		}
	}
	if len(got.Skipped) != 5 {
		t.Errorf("skipped %d, want 5:\n%s", len(got.Skipped), s)
	}
}

func TestLuLu(t *testing.T) {
	data := `{
	  "/usr/bin/curl": [
	    {"key": "/usr/bin/curl", "path": "/usr/bin/curl", "name": "curl", "endpointAddr": "example.com", "endpointPort": "443", "action": 0},
	    {"path": "/usr/bin/curl", "endpointAddr": "*", "endpointPort": "*", "action": 1},
	    {"path": "/usr/bin/curl", "endpointAddr": "^ads\\.", "isEndpointAddrRegex": true, "endpointPort": "*", "action": 0}
	  ],
	  "/usr/bin/ssh": [
	    {"endpointAddr": "192.0.2.4", "endpointPort": "22", "action": "1"},
	    {"endpointAddr": "a.example", "endpointPort": "*", "action": 0, "expiration": 1767225600},
	    {"endpointAddr": "a.example", "endpointPort": "*", "action": 7},
	    {"endpointAddr": "a.example", "endpointPort": "*", "action": 0, "scope": 1}
	  ]
	}`
	got := mustRead(t, LuLu, data)
	want := []map[string]string{
		{"program": "/usr/bin/curl", "host": "example.com", "match": "exact", "port": "443", "action": "deny"},
		{"program": "/usr/bin/curl", "action": "allow"},
		{"program": "/usr/bin/curl", "host": `^ads\.`, "match": "regex", "action": "deny"},
		{"program": "/usr/bin/ssh", "ip": "192.0.2.4", "port": "22", "action": "allow"},
	}
	if !reflect.DeepEqual(fields(got), want) {
		t.Errorf("rules\n got %v\nwant %v", fields(got), want)
	}
	s := skipped(got)
	for _, w := range []string{"/usr/bin/ssh rule 2: it ends at a time", "/usr/bin/ssh rule 3: action 7 is not known", "/usr/bin/ssh rule 4: scope"} {
		if !strings.Contains(s, w) {
			t.Errorf("skipped %q; want %q", s, w)
		}
	}
	// The program keys come in a fixed order, so the same file gives the
	// same rules every time.
	again := mustRead(t, LuLu, data)
	if !reflect.DeepEqual(fields(again), fields(got)) {
		t.Error("two reads of one file differ")
	}
}

func TestReadRefuses(t *testing.T) {
	for _, c := range []struct{ format, data string }{
		{"csv", "a,b"},
		{LSRules, "not json"},
		{LSRules, `{"rules": 3}`},
		{LuLu, `[]`},
		{Zoyya, "[[rule]]\naction = \"bogus\"\n"},
		{LSRules, `{"rules": []}`},
		{LuLu, `{}`},
		{OpenSnitch, `{}`},
		{OpenSnitch, `[]`},
		{OpenSnitch, `{"name": "a"} trailing`},
		{OpenSnitch, ``},
		{LSRules, `{"rules": []} trailing`},
	} {
		if _, err := Read(c.format, []byte(c.data), now); err == nil {
			t.Errorf("%s %q was read", c.format, c.data)
		}
	}
	big := make([]byte, rules.MaxFileBytes+1)
	if _, err := Read(LSRules, big, now); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a file over the limit: %v", err)
	}
	// One list may expand into more rules than a file may hold.
	hosts := make([]string, rules.MaxRules+1)
	for i := range hosts {
		hosts[i] = `"h.example"`
	}
	many := `{"rules": [{"action": "deny", "process": "any", "remote-hosts": [` + strings.Join(hosts, ",") + `]}]}`
	if _, err := Read(LSRules, []byte(many), now); !errors.Is(err, ErrTooLarge) {
		t.Errorf("more rules than a file holds: %v", err)
	}
}

// checkResult holds for every file a reader takes: every rule it gives is
// one zoyya can create, and there are no more than a file may hold.
func checkResult(t *testing.T, r Result) {
	t.Helper()
	if len(r.Rules) > rules.MaxRules {
		t.Fatalf("%d rules", len(r.Rules))
	}
	for _, e := range r.Rules {
		f := maps.Clone(e.Fields)
		if v, ok := f["off"]; ok && v != "true" {
			t.Fatalf("off %q", v)
		}
		delete(f, "off")
		if _, err := rules.ApplyFields(rules.Rule{}, f, now); err != nil {
			t.Fatalf("rule %v from %s: %v", e.Fields, e.From, err)
		}
	}
}

func FuzzReadLSRules(f *testing.F) {
	f.Add([]byte(`{"rules":[{"action":"deny","process":"any","remote-hosts":["a.example"],"ports":"1-9"}],"denied-remote-domains":"b.example"}`))
	f.Add([]byte(`{"rules":[{"action":"allow","process":"/bin/x","remote":"local-net","disabled":true}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := Read(LSRules, data, now); err == nil {
			checkResult(t, r)
		}
	})
}

func FuzzReadLuLu(f *testing.F) {
	f.Add([]byte(`{"/bin/x":[{"endpointAddr":"*","endpointPort":"*","action":1},{"endpointAddr":"a\\.b","isEndpointAddrRegex":true,"action":0}]}`))
	f.Add([]byte(`{"/bin/x":[{"endpointAddr":"192.0.2.1","endpointPort":"80","action":"0"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := Read(LuLu, data, now); err == nil {
			checkResult(t, r)
		}
	})
}

func FuzzReadZoyya(f *testing.F) {
	f.Add([]byte("[[rule]]\nprogram = \"/bin/x\"\nhost = \"a.example\"\naction = \"deny\"\nenabled = false\n"))
	f.Add([]byte("mode = \"silent-allow\"\n[[rule]]\nip = \"10.0.0.0/8\"\naction = \"allow\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := Read(Zoyya, data, now); err == nil {
			checkResult(t, r)
		}
	})
}
