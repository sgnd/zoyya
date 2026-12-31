package rules

import (
	"strings"
	"testing"
)

// A rule pinned to the hash of a file and the file as it is now: an allow
// or hide holds for that content alone, a deny, ask or notify for the
// program whatever its file holds, so replacing the file frees nothing. A
// changed file is a known fact: an ask stays an ask.
func TestMatchPinToAHash(t *testing.T) {
	pinned, changed := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	const always, onlySame = true, false
	for _, on := range []struct {
		name, rule string
		set        func(*Connection, string)
	}{
		{"the program", "program = \"/usr/bin/curl\"", func(c *Connection, h string) { c.Program.Hash = h }},
		{"a parent", "program = \"/opt/x\"\nchildren = true", func(c *Connection, h string) {
			c.Parents, c.ParentsKnown = []Program{{Path: "/opt/x", NoID: true, Hash: h}}, true
		}},
	} {
		for action, holds := range map[string]bool{"allow": onlySame, "hide": onlySame, "deny": always, "ask": always, "notify": always} {
			for _, file := range []struct {
				name, hash string
				want       bool
			}{{"same", pinned, true}, {"changed", changed, holds}, {"no hash", "", holds}} {
				t.Run(on.name+"/"+action+"/"+file.name, func(t *testing.T) {
					m := matcherFor(t, ruleDoc(on.rule+"\nidentity = \"sha256:"+pinned+"\"\naction = \""+action+"\""))
					c := baseConn()
					on.set(&c, file.hash)
					d := m.Match(Query{}, c)
					if got := d.Matched || d.Hide || d.Notify; got != file.want {
						t.Fatalf("matched = %v, want %v (%+v)", got, file.want, d)
					}
					if d.Matched && file.hash != "" && (d.Unknown || d.Verdict.String() != action) {
						t.Fatalf("decision = %+v, want %s by what is known", d, action)
					}
				})
			}
		}
	}
}

// A deny pinned to a hash holds for its own path only: a store path of
// another version is the same program only when the hash is the same.
func TestMatchPinnedDenyOfAnotherStoreVersion(t *testing.T) {
	m := matcherFor(t, ruleDoc("program = \"/opt/homebrew/Cellar/curl/8.5.0/bin/curl\"\nidentity = \"sha256:"+strings.Repeat("cd", 32)+"\"\naction = \"deny\""))
	c := baseConn()
	c.Program.Path = "/opt/homebrew/Cellar/curl/8.6.0/bin/curl"
	if d := m.Match(Query{}, c); d.Matched {
		t.Fatalf("decision = %+v, want none", d)
	}
}
