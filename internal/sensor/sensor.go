// Package sensor is the seam between zoyyad and the part of each platform
// that sees connections: the Sensor interface, the Event it reports, and the
// proof of a program's identity that every platform shares. It has no
// platform code; internal/sensor/linux fills it on Linux, and Fake in tests.
//
// This step only observes outgoing connects and sends: a sensor reports
// them, with the program and the parents it could prove, and holds or
// denies nothing.
package sensor

import (
	"context"
	"net/netip"
	"time"
)

// Event is one outgoing connect, or one send with an address on a UDP
// socket that is not connected, that the sensor saw.
type Event struct {
	Seen    time.Time
	Process ProcessKey
	Program Program
	// Parents are the processes that started this one, the nearest first,
	// each with its program as far as it was proven.
	Parents []Parent
	// ParentsKnown tells that Parents is the whole chain, up to the first
	// process of the system. When it is false, processes the sensor does not
	// know may stand above the last parent.
	ParentsKnown bool
	UID, GID     uint32
	// Comm is the name the process gave itself: shown, never matched.
	Comm     string
	CgroupID uint64
	Cookie   uint64 // the socket's, for its whole life
	// Netns is the cookie of the socket's network namespace, the one it
	// lives in whatever the process did after.
	Netns    uint64
	IP       netip.Addr
	Port     uint16
	Protocol uint8 // 6: TCP, 17: UDP
	// Send: a send with an address on a UDP socket that is not connected.
	// Otherwise a connect. A send on a connected socket is not seen: the
	// kernel runs no hook for it, and the socket's last connect names who
	// connected it (Socket).
	Send bool
}

// Socket is what the kernel holds of one TCP or UDP socket, from its
// creation to its release.
type Socket struct {
	Cookie uint64
	Netns  uint64 // the cookie of its network namespace
	// Created: the sensor saw the socket made. A socket made before the
	// programs were loaded is known from its first connect only.
	Created bool
	// Connected: the socket has a last connect, and Last is it, with the
	// program of the process that made it. That program is unknown when
	// the process ran exec since (WhyExecSince): it may now send on a
	// socket the old program connected. There is no time limit: a connected
	// UDP socket sends with no hook, so its next packet may come hours after
	// its connect.
	Connected bool
	Last      Event
}

// Sink takes what a sensor sees.
type Sink interface {
	// Observe records one connection. It never blocks.
	Observe(ev Event)
}

// Status is how one finding of a sensor stands.
type Status uint8

// The statuses of a Check. The zero value is Fail, so a check whose status
// nobody set counts as a fault.
const (
	Fail         Status = iota
	OK                  // the check passed
	NotInstalled        // a part that comes later: not a fault
)

// Check is one finding of a sensor about the system it runs on, for
// `doctor`.
type Check struct {
	Name    string
	Status  Status
	Message string
	Fix     string // how to put a failed check right; empty otherwise
}

// Sensor is the platform's eyes.
type Sensor interface {
	// Run sees connections and gives each one to sink until ctx ends. It
	// returns why it could not start or stopped early, nil when ctx ended.
	Run(ctx context.Context, sink Sink) error
	// Checks are what the sensor found about the system, so far.
	Checks() []Check
}

// Fake is a sensor that reports the events it is given, then waits for ctx.
type Fake struct {
	Events []Event
	Found  []Check
}

// Run gives each event to sink, then waits until ctx ends.
func (f *Fake) Run(ctx context.Context, sink Sink) error {
	for _, ev := range f.Events {
		sink.Observe(ev)
	}
	<-ctx.Done()
	return nil
}

// Checks returns Found.
func (f *Fake) Checks() []Check { return append([]Check(nil), f.Found...) }
