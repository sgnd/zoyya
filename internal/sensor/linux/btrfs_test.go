package linux

import (
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// On btrfs a program is proven when the kernel describes btrfs's types to
// the programs; on a kernel that does not, the line is a fault with a fix.
// Without btrfs the line passes either way.
func TestBtrfsCheck(t *testing.T) {
	tests := []struct {
		name                     string
		root, program, described bool
		status                   sensor.Status
		says                     string
	}{
		{"neither", false, false, false, sensor.OK, "is on btrfs"},
		{"neither, types described", false, false, true, sensor.OK, "is on btrfs"},
		{"the root, described", true, false, true, sensor.OK, "the root file system is btrfs: programs on btrfs are proven"},
		{"a program, described", false, true, true, sensor.OK, "a program Zoyya saw runs from btrfs: programs on btrfs are proven"},
		{"the root, not described", true, false, false, sensor.Fail, "the root file system is btrfs, and the kernel does not describe"},
		{"a program, not described", false, true, false, sensor.Fail, "a program Zoyya saw runs from btrfs, and the kernel does not describe"},
		{"both, described", true, true, true, sensor.OK, "the root file system is btrfs: programs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := btrfsCheck(tt.root, tt.program, tt.described)
			if c.Name != "btrfs" || c.Status != tt.status || !strings.Contains(c.Message, tt.says) {
				t.Fatalf("%+v", c)
			}
			if (c.Fix != "") != (tt.status == sensor.Fail) {
				t.Fatalf("%+v: a failed line has a fix, a passed one none", c)
			}
		})
	}
}
