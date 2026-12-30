package main

import (
	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/sensor/linux"
	"github.com/sgnd/zoyya/internal/service"
	"github.com/sgnd/zoyya/internal/wayin"
)

// platformSensor makes the pin folder, then the eBPF sensor, on every
// process of the system, with its programs and state maps pinned there. A
// pin folder another account could change stops zoyyad: it is refused
// before anything runs. Without a bpf file system the sensor runs
// unpinned, and the pin folder's doctor line says so. The queue runs too:
// each new outgoing flow is joined to its program and decided by the rules
// (the observer is the sensor's decider).
func platformSensor() (sensor.Sensor, error) {
	pins, err := linux.MakePinFolder(service.PinFolder)
	if err != nil {
		return nil, err
	}
	o := linux.Options{Found: []sensor.Check{pins}, Queue: true}
	if pins.Status == sensor.OK {
		o.Pins = service.PinFolder
	}
	return linux.New(o), nil
}

// platformFacts reads the locality of an address from the host's routes,
// and the file servers from its mount table.
func platformFacts() daemon.Facts { return linux.NewFacts() }

// platformCallers looks at the processes above each caller in /proc, runs
// the person check of Linux, polkit through busctl or a typed code on the
// caller's terminal, and reads how each caller's session reaches this
// machine from /proc, /sys and `wg`.
func platformCallers() callers {
	return callers{ancestors: caller.AncestorsOf, person: presence.NewLinux(service.Exec{}),
		wayIn: wayin.Look(wayin.NewLinux(service.Exec{}.Output))}
}

// platformProgramPath reads a rule's program as the sensor sees it: by its
// full path, with links followed.
func platformProgramPath() func(string) string { return daemon.SecureProgramPath }
