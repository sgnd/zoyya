package linux

import (
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// On btrfs the device stat gives a file is not the one the kernel records,
// so no program there is proven in this release; doctor says so as a part
// that comes later, not as a fault.
func TestBtrfsCheck(t *testing.T) {
	tests := []struct {
		name          string
		root, program bool
		status        sensor.Status
		says          string
	}{
		{"neither", false, false, sensor.OK, "is on btrfs"},
		{"the root", true, false, sensor.NotInstalled, "the root file system is btrfs"},
		{"a program", false, true, sensor.NotInstalled, "a program zoyya saw runs from btrfs"},
		{"both", true, true, sensor.NotInstalled, "the root file system is btrfs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := btrfsCheck(tt.root, tt.program)
			if c.Name != "btrfs" || c.Status != tt.status || !strings.Contains(c.Message, tt.says) || c.Fix != "" {
				t.Fatalf("%+v", c)
			}
			if tt.status == sensor.NotInstalled && !strings.Contains(c.Message, "show as not proven; a later release of zoyya proves them") {
				t.Fatalf("%+v: the line says what it means", c)
			}
		})
	}
}
