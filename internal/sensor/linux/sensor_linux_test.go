package linux

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// Checks holds the btrfs line once the host is open. On a btrfs host (its
// root, or a program zoyya saw) the line passes where the programs found
// btrfs's types, and is a fault where they did not. Before the host is
// open, the sensor does not know yet and says nothing.
func TestChecksHoldTheBtrfsLineOfTheHost(t *testing.T) {
	tests := []struct {
		name                 string
		open                 bool
		root, program, types bool
		want                 sensor.Status
	}{
		{"not open yet", false, false, false, true, 0},
		{"no btrfs", true, false, false, false, sensor.OK},
		{"a btrfs root, types found", true, true, false, true, sensor.OK},
		{"a program on btrfs, types found", true, false, true, true, sensor.OK},
		{"a btrfs root, no types", true, true, false, false, sensor.Fail},
		{"a program on btrfs, no types", true, false, true, false, sensor.Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Options{})
			s.addChecks(sensor.Check{Name: "programs", Status: sensor.OK, Message: "attached"})
			if tt.open {
				h := &procHost{}
				h.btrfsSeen.Store(tt.program)
				s.mu.Lock()
				s.host, s.rootFS, s.btrfsTypes = h, tt.root, tt.types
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

// When the DNS programs do not run, the sensor has no DNS reader, and
// doctor's line of the host names is a fault that says why, with a fix;
// the rest of the sensor is not touched.
func TestNamesOffLeavesNoReaderAndSaysWhy(t *testing.T) {
	s := New(Options{Netns: 1})
	if d := s.openNames(nil, errors.New("the kernel refused the DNS programs: invalid zero-sized read")); d != nil {
		t.Fatalf("a DNS reader %+v without the DNS programs", d)
	}
	var line sensor.Check
	for _, c := range s.Checks() {
		if c.Name == "host names" {
			line = c
		}
	}
	if line.Status != sensor.Fail || line.Fix == "" || !strings.Contains(line.Message, "the kernel refused the DNS programs") {
		t.Fatalf("doctor: %+v", line)
	}
}

// The DNS programs load in a collection of their own. Every map they read
// must come from the running collection: one left out would be a private,
// empty copy, and the egress program would then deny nothing by the
// standing deny map.
func TestTheDNSProgramsShareEveryMapTheyRead(t *testing.T) {
	spec := loadTestSpec(t)
	shared := dnsMaps(objectMaps{})
	for _, name := range []string{"zoyya_dns_out", "zoyya_dns_in"} {
		p := spec.Programs[name]
		if p == nil {
			t.Fatalf("no program %s", name)
		}
		for _, ins := range p.Instructions {
			if !ins.IsLoadFromMap() {
				continue
			}
			ref := ins.Reference()
			if spec.Maps[ref] == nil {
				continue // a variable of .rodata or .bss, not a map of the object
			}
			if _, ok := shared[ref]; !ok {
				t.Errorf("%s reads the map %s, which openDNS does not share", name, ref)
			}
		}
	}
}
