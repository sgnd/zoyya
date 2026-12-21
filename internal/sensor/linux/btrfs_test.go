package linux

import (
	"strings"
	"testing"
)

// On btrfs the device stat gives a file is not the one the kernel records,
// so no program there is proven in this release; doctor says so.
func TestBtrfsCheck(t *testing.T) {
	tests := []struct {
		name          string
		root, program bool
		ok            bool
		says          string
	}{
		{"neither", false, false, true, "is on btrfs"},
		{"the root", true, false, false, "the root file system is btrfs"},
		{"a program", false, true, false, "a program zoyya saw runs from btrfs"},
		{"both", true, true, false, "the root file system is btrfs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := btrfsCheck(tt.root, tt.program)
			if c.Name != "btrfs" || c.OK != tt.ok || !strings.Contains(c.Message, tt.says) {
				t.Fatalf("%+v", c)
			}
			if !tt.ok && (!strings.Contains(c.Message, "show as not proven in this release") || c.Fix == "") {
				t.Fatalf("%+v: a failed line says what it means and what to do", c)
			}
			if tt.ok && c.Fix != "" {
				t.Fatalf("%+v: a passed line has no fix", c)
			}
		})
	}
}
