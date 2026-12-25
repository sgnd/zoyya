package linux

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/service"
)

// The README's table of the fail state lines has one row per line that
// `zoyya doctor` prints, no more and no fewer, so a new limit cannot ship
// unexplained and a retired one cannot linger in the docs.
func TestReadmeNamesEveryFailStateLine(t *testing.T) {
	b, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(b), "in a line `sensor: fail state: …`")
	if !ok {
		t.Fatal("README.md does not introduce the lines `sensor: fail state: …`")
	}
	table, _, _ = strings.Cut(table, "\n\n#")
	var got []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z ]+)` \\|").FindAllStringSubmatch(table, -1) {
		got = append(got, m[1])
	}
	var want []string
	for _, c := range failGapChecks(service.WatchdogTimeout) {
		want = append(want, strings.TrimPrefix(c.Name, "fail state: "))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("README names the fail state lines %q, doctor prints %q", got, want)
	}
}
