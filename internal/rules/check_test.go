package rules

import (
	"reflect"
	"testing"
	"time"
)

func TestCheckNotes(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	set := Set{Rules: []Rule{
		{Program: "/usr/bin/curl", Action: ActionDeny},                        // 1: by program, denies
		{Program: "curl", Host: "example.com", Action: ActionAllow},           // 2: nothing to say
		{Program: "app", Identity: "signer:Example Corp", Action: ActionDeny}, // 3: signer and by program
		{Program: "kernel", Action: ActionAllow},                              // 4: kernel allow
		{Host: "example.com", Action: ActionDeny, Expires: Expiry{Kind: ExpiresAt, // 5: ended
			End: now.Add(-time.Minute)}},
		{Group: GroupSystem, Action: ActionAsk, Off: true}, // 6: off: no note
		{Program: "*", Host: "example.org", Action: ActionDeny},
		{Account: "1000", Host: "example.org", Action: ActionDeny},  // 8: by account, denies
		{Account: "1000", Host: "example.org", Action: ActionAllow}, // 9: nothing to say
	}}
	got := Check(set, now, "linux")
	want := []Note{
		{Number: 1, Kind: NoteUnknownProgram},
		{Number: 3, Kind: NoteSignerNoMatch},
		{Number: 3, Kind: NoteUnknownProgram},
		{Number: 4, Kind: NoteKernelAllow},
		{Number: 5, Kind: NoteEnded},
		{Number: 8, Kind: NoteUnknownAccount},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].Number != want[i].Number || got[i].Kind != want[i].Kind || got[i].Text == "" {
			t.Fatalf("note %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// On another system a signer rule can match: no note.
	for _, n := range Check(set, now, "darwin") {
		if n.Kind == NoteSignerNoMatch {
			t.Fatal("a signer note on darwin")
		}
	}
	if got := Check(Set{}, now, "linux"); !reflect.DeepEqual(got, []Note{}) {
		t.Fatalf("an empty set gave %v", got)
	}
}
