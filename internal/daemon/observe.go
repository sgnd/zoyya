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

// unknownParents ends the list of parents of a row whose chain is not
// whole: processes the sensor does not know may stand above the last one.
const unknownParents = "unknown"

// Observe writes one connection: a connect, or a UDP send with an address.
// Its host stays unknown until the sensor reads DNS answers. The program's
// hash is empty until the sensor has hashed its file.
func (o Observer) Observe(ev sensor.Event) {
	if o.Log == nil {
		return
	}
	o.Log.Observe(store.Connection{
		SeenAt:     ev.Seen,
		Account:    strconv.FormatUint(uint64(ev.UID), 10),
		Program:    store.Program{Path: ev.Program.Display(ev.Comm), SHA256: ev.Program.Hash},
		Parents:    parents(ev),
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

// parents are the texts of the parents of ev for its row, the nearest
// first, each shown as its program is: proven or marked unknown. A chain
// that is not whole ends in "unknown".
func parents(ev sensor.Event) []string {
	out := make([]string, 0, len(ev.Parents)+1)
	for _, p := range ev.Parents {
		out = append(out, p.Program.Display(p.Comm))
	}
	if !ev.ParentsKnown {
		out = append(out, unknownParents)
	}
	return out
}
