//go:build !linux

package main

import "github.com/sgnd/zoyya/internal/sensor"

// platformSensor is the sensor of this system: none yet.
func platformSensor() (sensor.Sensor, error) { return nil, nil }
