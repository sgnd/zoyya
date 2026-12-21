package daemon

import (
	"strconv"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// Observer is the sink of the sensor: it writes each connection the sensor
// sees into the log. It never blocks: the log's queue drops and counts.
type Observer struct {
	Log *store.Store // nil: no log, and nothing is written
}

// The sensor of this step holds and denies nothing, so every connection it
// sees went out as in silent-allow, whatever mode the settings name.
const (
	observedVerdict = "allow"
	observedBy      = "mode"
	observedMode    = "silent-allow"
)

// Observe writes one connection. Its host stays unknown until the sensor
// reads DNS answers.
func (o Observer) Observe(ev sensor.Event) {
	if o.Log == nil {
		return
	}
	o.Log.Observe(store.Connection{
		SeenAt:     ev.Seen,
		Account:    strconv.FormatUint(uint64(ev.UID), 10),
		Program:    store.Program{Path: ev.Program.Display(ev.Comm)},
		Direction:  "out",
		HostSource: "unknown",
		IP:         ev.IP.Unmap().String(),
		Port:       ev.Port,
		Protocol:   protocolName(ev.Protocol),
		Verdict:    observedVerdict,
		DecidedBy:  observedBy,
		Mode:       observedMode,
	})
}

// protocolName is the name of an IP protocol in the log, or its number.
func protocolName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.Itoa(int(p))
}
