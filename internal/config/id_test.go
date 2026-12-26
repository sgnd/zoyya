//go:build linux || darwin

package config

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
)

var givenID = regexp.MustCompile(`^r-[0-9a-f]{16}$`)

// The fixtures as files written before rules had ids.
var (
	oldDenyCurl  = strings.ReplaceAll(denyCurl, "id = \"deny-curl\"\n", "")
	oldAllowCurl = strings.ReplaceAll(strings.ReplaceAll(allowCurl, "id = \"deny-curl\"\n", ""), "id = \"allow-curl\"\n", "")
)

func ids(set rules.Set) []string {
	out := make([]string, 0, len(set.Rules))
	for _, r := range set.Rules {
		out = append(out, r.ID)
	}
	return out
}

// A file from before rules had ids is given them once: in force, in the
// file, and the same after a restart.
func TestOldFileIsGivenIDsOnce(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, oldAllowCurl)
	snap := f.open().Current()
	got := ids(snap.Local())
	if len(got) != 2 || !givenID.MatchString(got[0]) || !givenID.MatchString(got[1]) || got[0] == got[1] {
		t.Fatalf("ids in force %v", got)
	}
	file := mustParse(t, f.read(RulesFile))
	if strings.Join(ids(file), ",") != strings.Join(got, ",") {
		t.Fatalf("ids in the file %v; in force %v", ids(file), got)
	}
	if st := state(t, snap, RulesFile); st.From != FromFile || len(st.Held) != 0 || len(st.Problems) != 0 {
		t.Fatalf("state %+v", st)
	}
	before := f.read(RulesFile)
	restart := f.open().Current()
	if strings.Join(ids(restart.Local()), ",") != strings.Join(got, ",") || f.read(RulesFile) != before {
		t.Fatalf("after a restart: ids %v; the file changed: %v", ids(restart.Local()), f.read(RulesFile) != before)
	}
}

// The same old file read at a start after an earlier run: the last good copy
// has no ids either, and the rules still get them without a part held.
func TestOldFileAndOldCopyAreGivenIDs(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, oldDenyCurl)
	putFile(t, f.paths.State+"/"+LastGoodDir+"/"+RulesFile, oldDenyCurl)
	snap := f.open().Current()
	st := state(t, snap, RulesFile)
	if len(st.Held) != 0 || len(snap.Local().Rules) != 1 || !givenID.MatchString(snap.Local().Rules[0].ID) {
		t.Fatalf("held %v rules %+v", st.Held, snap.Local().Rules)
	}
}

// A hand edit that drops the id of a rule it keeps does not give the rule a
// new id, and a rule it adds without an id gets one.
func TestHandEditThatDropsAnIDKeepsIt(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	old := s.Current().Local().Rules[0].ID
	f.put(RulesFile, oldDenyCurl+"\n[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	snap := s.Reload(context.Background())
	got := ids(snap.Local())
	if len(got) != 2 || got[0] != old || !givenID.MatchString(got[1]) || got[1] == old {
		t.Fatalf("ids %v; want %s kept and a new one", got, old)
	}
	if st := state(t, snap, RulesFile); len(st.Held) != 0 {
		t.Fatalf("held %v", st.Held)
	}
	if strings.Join(ids(mustParse(t, f.read(RulesFile))), ",") != strings.Join(got, ",") {
		t.Fatalf("file ids %v", ids(mustParse(t, f.read(RulesFile))))
	}
}

// A hand edit that gives two rules one id is refused whole: the rules in
// force and their ids stay.
func TestHandEditThatDuplicatesAnIDIsRefused(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, allowCurl)
	s := f.open()
	before := ids(s.Current().Local())
	f.put(RulesFile, "[[rule]]\nid = \"x\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n\n[[rule]]\nid = \"x\"\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n")
	snap := s.Reload(context.Background())
	st := state(t, snap, RulesFile)
	if st.From != FromKept || !problemsHave(st, "already the id") {
		t.Fatalf("state %+v", st)
	}
	if strings.Join(ids(snap.Local()), ",") != strings.Join(before, ",") {
		t.Fatalf("ids %v; want %v", ids(snap.Local()), before)
	}
}

// While parts of a hand edit are held, the file is not written back (that
// would erase them), and the rules in force still have ids.
func TestHeldEditIsNotWrittenBack(t *testing.T) {
	f := newFixture(t)
	f.put(RulesFile, denyCurl)
	s := f.open()
	edit := "[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n"
	f.put(RulesFile, edit)
	snap := s.Reload(context.Background())
	if len(state(t, snap, RulesFile).Held) == 0 {
		t.Fatal("nothing held")
	}
	if f.read(RulesFile) != edit {
		t.Fatalf("the file was written back:\n%s", f.read(RulesFile))
	}
	for _, r := range snap.Local().Rules {
		if r.ID == "" {
			t.Fatalf("rule without an id in force: %+v", r)
		}
	}
}
