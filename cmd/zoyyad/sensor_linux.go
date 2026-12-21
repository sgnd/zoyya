package main

import (
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/sensor/linux"
)

// platformSensor is the eBPF sensor, on every process of the system.
func platformSensor() sensor.Sensor { return linux.New(linux.Options{}) }
