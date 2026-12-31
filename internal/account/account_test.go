package account

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubordinateUIDsCountAgainstTheOwnerOfTheirRange(t *testing.T) {
	names := ParsePasswd(strings.NewReader("root:x:0:0::/root:/bin/sh\n#c\nann:x:1000:1000::/h:/bin/sh\nbad:x:nope\n"))
	ranges := ParseSubuid(strings.NewReader(
		"ann:100000:65536\n1001:165536:65536\ngone:231072:10\nroot:300000:10\n0:400000:10\n"+
			"x:0:10\nx:5:0\nbroken\n# note\n"), names)
	for _, tc := range []struct {
		uid  uint32
		want ID
	}{
		{0, 0},
		{1000, 1000},
		{100000, 1000},
		{165535, 1000},
		{165536, 1001},
		{231072, RangeBit | 231072},
		{231082, 231082},            // just past the range
		{300005, RangeBit | 300000}, // a range owned by root never counts as root
		{400000, RangeBit | 400000},
		{5, 5},
	} {
		a := &Table{read: farFuture, ranges: ranges}
		if got := a.Of(tc.uid, farFuture); got != tc.want {
			t.Errorf("uid %d: account %#x, want %#x", tc.uid, got, tc.want)
		}
	}
}

func TestAMissingTableLeavesEachUIDItsOwnAccount(t *testing.T) {
	a := &Table{passwd: "/nonexistent/passwd", subuid: "/nonexistent/subuid"}
	if got := a.Of(100000, farFuture); got != 100000 {
		t.Errorf("account %#x, want 100000", got)
	}
}

var farFuture = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

func TestUIDAndLogin(t *testing.T) {
	dir := t.TempDir()
	passwd, subuid := filepath.Join(dir, "passwd"), filepath.Join(dir, "subuid")
	for path, text := range map[string]string{passwd: "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/h:/bin/sh\n",
		subuid: "ann:100000:65536\ngone:231072:10\nroot:300000:10\n0:400000:10\n1001:500000:10\nann:600000:10\n1001:600005:10\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := NewTable(passwd, subuid)
	if uid, ok := a.UID("ann"); !ok || uid != 1000 {
		t.Errorf("ann: %d, %v", uid, ok)
	}
	if uid, ok := a.UID("root"); !ok || uid != 0 {
		t.Errorf("root: %d, %v", uid, ok)
	}
	if _, ok := a.UID("bob"); ok {
		t.Error("a name that is not there has a user id")
	}
	if _, ok := NewTable(filepath.Join(dir, "missing"), subuid).UID("ann"); ok {
		t.Error("a missing passwd file names ann")
	}
	// A range whose owner is not in passwd, and an id two owners' ranges
	// hold, have no known login; root's ranges are known, and nobody's.
	for _, tt := range []struct {
		uid, login uint32
		known      bool
	}{
		{0, 0, true}, {7, 7, true}, {1000, 1000, true},
		{100005, 1000, true}, {500001, 1001, true},
		{231073, 231073, false}, {231082, 231082, true},
		{300005, 300005, true}, {400000, 400000, true},
		{600001, 1000, true}, {600007, 600007, false}, {600012, 1001, true},
	} {
		if login, known := a.Login(tt.uid, time.Now()); login != tt.login || known != tt.known {
			t.Errorf("login of %d: %d, known %v; want %d, %v", tt.uid, login, known, tt.login, tt.known)
		}
	}
	// With no passwd file no named owner is known.
	if _, known := NewTable(filepath.Join(dir, "missing"), subuid).Login(100005, time.Now()); known {
		t.Error("a missing passwd file knows the owner of a range")
	}
	// Root is root without one: its ranges stay the system's.
	if login, known := NewTable(filepath.Join(dir, "missing"), subuid).Login(300005, time.Now()); login != 300005 || !known {
		t.Errorf("root's range without passwd: login %d, known %v", login, known)
	}
}
