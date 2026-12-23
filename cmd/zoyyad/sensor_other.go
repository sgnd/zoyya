//go:build !linux

package main

import "github.com/sgnd/zoyya/internal/sensor"

// platformSensor is the sensor of this system: none yet.
func platformSensor() (sensor.Sensor, error) { return nil, nil }

// platformCallers is how zoyyad tells who calls on this system: not yet, so
// every caller is unknown and no person check runs.
func platformCallers() callers { return callers{} }
