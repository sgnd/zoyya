package main

import (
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
