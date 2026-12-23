package daemon

import (
	"strings"
	"testing"
	"time"
)

func TestSubordinateUIDsCountAgainstTheOwnerOfTheirRange(t *testing.T) {
	names := parsePasswd(strings.NewReader("root:x:0:0::/root:/bin/sh\n#c\nann:x:1000:1000::/h:/bin/sh\nbad:x:nope\n"))
	ranges := parseSubuid(strings.NewReader(
		"ann:100000:65536\n1001:165536:65536\ngone:231072:10\nroot:300000:10\n0:400000:10\n"+
			"x:0:10\nx:5:0\nbroken\n# note\n"), names)
	for _, tc := range []struct {
		uid  uint32
		want account
	}{
		{0, 0},
		{1000, 1000},
		{100000, 1000},
		{165535, 1000},
		{165536, 1001},
		{231072, rangeBit | 231072},
		{231082, 231082},            // just past the range
		{300005, rangeBit | 300000}, // a range owned by root never counts as root
		{400000, rangeBit | 400000},
		{5, 5},
	} {
		a := &accounts{read: farFuture, ranges: ranges}
		if got := a.of(tc.uid, farFuture); got != tc.want {
			t.Errorf("uid %d: account %#x, want %#x", tc.uid, got, tc.want)
		}
	}
}

func TestAMissingTableLeavesEachUIDItsOwnAccount(t *testing.T) {
	a := &accounts{passwd: "/nonexistent/passwd", subuid: "/nonexistent/subuid"}
	if got := a.of(100000, farFuture); got != 100000 {
		t.Errorf("account %#x, want 100000", got)
	}
}

var farFuture = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
