package presence

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A text is cut between characters, never inside one, wherever the mark
// makes the cut fall.
func TestPlainTextCutsNoCharacter(t *testing.T) {
	for _, lead := range []string{"", "a"} {
		if got := plainText(lead + strings.Repeat("é", MaxText)); !utf8.ValidString(got) || !strings.HasSuffix(got, "é"+cutMark) {
			t.Errorf("lead %q: cut inside a character: %q", lead, got[len(got)-len(cutMark)-4:])
		}
	}
}
