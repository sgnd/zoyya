package linux

import (
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// Checks holds the btrfs line once the host is open, and on a btrfs host
// (its root, or a program zoyya saw) that line is a part that comes later.
// Before the host is open, the sensor does not know yet and says nothing.
func TestChecksHoldTheBtrfsLineOfTheHost(t *testing.T) {
	tests := []struct {
		name          string
		open          bool
		root, program bool
		want          sensor.Status
	}{
		{"not open yet", false, false, false, 0},
		{"no btrfs", true, false, false, sensor.OK},
		{"a btrfs root", true, true, false, sensor.NotInstalled},
		{"a program on btrfs", true, false, true, sensor.NotInstalled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Options{})
			s.addChecks(sensor.Check{Name: "programs", Status: sensor.OK, Message: "attached"})
			if tt.open {
				h := &procHost{}
				h.btrfsSeen.Store(tt.program)
				s.mu.Lock()
				s.host, s.rootFS = h, tt.root
				s.mu.Unlock()
			}
			var btrfs []sensor.Check
			for _, c := range s.Checks() {
				if c.Name == "btrfs" {
					btrfs = append(btrfs, c)
				}
			}
			if !tt.open {
				if len(btrfs) != 0 {
					t.Fatalf("a btrfs line before the host is open: %+v", btrfs)
				}
				return
			}
			if len(btrfs) != 1 || btrfs[0].Status != tt.want {
				t.Fatalf("btrfs lines %+v, want one with status %v", btrfs, tt.want)
			}
		})
	}
}
