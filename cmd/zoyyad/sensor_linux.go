package main

import (
	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/sensor/linux"
	"github.com/sgnd/zoyya/internal/service"
)

// platformSensor makes the pin folder, then the eBPF sensor, on every
// process of the system. A pin folder another account could change stops
// zoyyad: it is refused before anything runs.
func platformSensor() (sensor.Sensor, error) {
	pins, err := linux.MakePinFolder(service.PinFolder)
	if err != nil {
		return nil, err
	}
	return linux.New(linux.Options{Found: []sensor.Check{pins}}), nil
}

// platformCallers looks at the processes above each caller in /proc, and
// runs the person check of Linux, polkit through busctl or a typed code on
// the caller's terminal.
func platformCallers() callers {
	return callers{ancestors: caller.AncestorsOf, person: presence.NewLinux(service.Exec{})}
}
