//go:build !linux

package main

import (
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/sensor"
)

// platformSensor is the sensor of this system: none yet.
func platformSensor() (sensor.Sensor, error) { return nil, nil }

// platformFacts is what this system tells of a connection: nothing yet.
func platformFacts() daemon.Facts { return nil }

// platformCallers is how zoyyad tells who calls on this system: not yet, so
// every caller is unknown and no person check runs.
func platformCallers() callers { return callers{} }

// platformProgramPath is how a rule's program is checked here: not at all,
// since a name is a program identifier on this system.
func platformProgramPath() func(string) string { return nil }
