package linux

import (
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The line of replaced programs informs: it counts both causes and is
// never a fault, since restarting the program proves it again.
func TestReplacedCheck(t *testing.T) {
	if c := replacedCheck(0, 0); c.Status != sensor.OK || !strings.Contains(c.Message, "no program") {
		t.Fatalf("%+v", c)
	}
	c := replacedCheck(3, 2)
	if c.Name != "replaced programs" || c.Status != sensor.OK || c.Fix != "" ||
		!strings.Contains(c.Message, "unknown 3 time(s) because zoyyad had not proven") ||
		!strings.Contains(c.Message, "2 time(s) because its file system keeps no birth time") {
		t.Fatalf("%+v", c)
	}
}
