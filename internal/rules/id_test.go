package rules

import (
	"regexp"
	"testing"
)

var newIDForm = regexp.MustCompile(`^r-[0-9a-f]{16}$`)

func TestNewIDIsFreshAndWellFormed(t *testing.T) {
	set := Set{Rules: []Rule{{ID: "web-1", Action: ActionDeny}}}
	seen := map[string]bool{}
	for range 1000 {
		id, err := NewID(set)
		if err != nil {
			t.Fatal(err)
		}
		if !newIDForm.MatchString(id) || checkName(id) != "" {
			t.Fatalf("id %q is not r- and 16 hex digits", id)
		}
		if seen[id] {
			t.Fatalf("id %q issued twice", id)
		}
		seen[id] = true
	}
}
