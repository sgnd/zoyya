package rules

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

var fieldsNow = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

func TestApplyFieldsBuildsTheRule(t *testing.T) {
	got, err := ApplyFields(Rule{}, map[string]string{
		"program": "curl", "host": "example.com", "port": "443", "protocol": "tcp",
		"action": "deny", "direction": "outgoing", "owner": "me", "expires": "5m",
		"priority": "true", "note": "from the shell",
	}, fieldsNow)
	if err != nil {
		t.Fatal(err)
	}
	want := Rule{
		Program: "curl", Host: "example.com", Port: Port{443, 443}, Protocol: Protocol{Set: true, Number: ProtocolTCP},
		Action: ActionDeny, Direction: DirectionOut, Owner: OwnerMe, Priority: true, Note: "from the shell",
		Expires: Expiry{Kind: ExpiresAt, End: fieldsNow.Add(5 * time.Minute)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestApplyFieldsEditsAndClears(t *testing.T) {
	old := Rule{Program: "curl", Host: "example.com", Port: Port{443, 443}, Action: ActionDeny, Note: "x", Priority: true}
	got, err := ApplyFields(old, map[string]string{"host": "", "ip": "192.0.2.0/24", "port": "any", "priority": "false", "note": ""}, fieldsNow)
	if err != nil {
		t.Fatal(err)
	}
	want := Rule{Program: "curl", IP: "192.0.2.0/24", Action: ActionDeny}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if old.Host != "example.com" {
		t.Fatal("the old rule was changed")
	}
}

func TestApplyFieldsRefusesBadValues(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]string
		field  string
	}{
		{"no action", map[string]string{"program": "curl"}, "action"},
		{"unknown action", map[string]string{"action": "block"}, "action"},
		{"bad port", map[string]string{"action": "deny", "port": "70000"}, "port"},
		{"bad bool", map[string]string{"action": "deny", "priority": "yes"}, "priority"},
		{"bad direction", map[string]string{"action": "deny", "direction": "sideways"}, "direction"},
		{"bad expires", map[string]string{"action": "deny", "expires": "soon"}, "expires"},
		{"two destinations", map[string]string{"action": "deny", "host": "a.example", "ip": "192.0.2.1"}, "ip"},
		{"unknown field", map[string]string{"action": "deny", "colour": "red"}, "colour"},
		{"id is not a flag", map[string]string{"action": "deny", "id": "x"}, "id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ApplyFields(Rule{}, tc.fields, fieldsNow)
			var ve *ValidationError
			if !errors.As(err, &ve) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want a ValidationError", err)
			}
			found := false
			for _, f := range ve.Faults {
				found = found || f.Field == tc.field
			}
			if !found {
				t.Fatalf("no fault for %s in %v", tc.field, err)
			}
		})
	}
}

// FieldValues is the inverse of ApplyFields: the flags it gives build the
// same rule again. That is what makes an undo command exact.
func TestFieldValuesRoundTrip(t *testing.T) {
	for _, r := range []Rule{
		{Action: ActionDeny},
		{Program: "/usr/bin/curl", Host: "*.github.com", Match: MatchGlob, Port: Port{8000, 8100}, Action: ActionAllow},
		{Program: "ssh", Via: "/usr/bin/sudo", Owner: OwnerSystem, Direction: DirectionOut, Action: ActionAsk, Protected: true},
		{Program: "/usr/bin/curl", Account: "1000", Action: ActionDeny},
		{Program: "app", Children: true, Identity: "sha256:" + string(make64('a')), Action: ActionDeny, Note: `say "hi"`},
		{Signed: true, Net: NetLocal, Protocol: Protocol{Set: true, Number: 47}, Action: ActionNotify, Priority: true},
		{IP: "2001:db8::/32", Protocol: Protocol{Set: true, Number: ProtocolUDP}, Action: ActionHide,
			Expires: Expiry{Kind: ExpiresAt, End: fieldsNow.Add(time.Hour)}},
	} {
		got, err := ApplyFields(Rule{}, fieldMap(FieldValues(r)), fieldsNow)
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		if !reflect.DeepEqual(got, r) {
			t.Fatalf("got %+v\nwant %+v", got, r)
		}
	}
}

func TestFieldValuesOrderAndText(t *testing.T) {
	r := Rule{Program: "curl", Host: "example.com", Port: Port{443, 443}, Action: ActionDeny}
	want := []Field{{"program", "curl"}, {"host", "example.com"}, {"port", "443"}, {"action", "deny"}}
	if got := FieldValues(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func make64(c byte) []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return b
}

func fieldMap(fs []Field) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		m[f.Name] = f.Value
	}
	return m
}
