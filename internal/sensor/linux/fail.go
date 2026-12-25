package linux

import (
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// failMapName is the map of the fail state: the fail action of the mode
// and the heartbeat of zoyyad's decision loop (bpf/sensor.c, fail_map).
const failMapName = "fail_map"

// failAfter is FAIL_AFTER of bpf/sensor.c: how old the heartbeat may be
// before the connect and send programs apply the fail action themselves.
const failAfter = 3 * time.Second

// failAction is the fail action of the mode, as the fail map holds it.
//
// This build has only failOpen, so no code of zoyyad can write the action
// under which the programs deny (FAIL_CLOSED, 1): the fail-closed modes
// come with the fail allow list, in a later step. failOpen is 0, the value
// of an entry nobody wrote.
type failAction uint32

const failOpen failAction = 0

// failState mirrors struct fail_state of bpf/sensor.c, the one entry of the
// fail map.
type failState struct {
	Heartbeat uint64 // CLOCK_MONOTONIC ns of the decision loop's last pass; 0: never
	Action    failAction
	Pad       uint32
}

// failActionOf is the fail action of mode m. This build fails open in
// every mode: the fail-closed action of the strict modes comes with the
// fail allow list (allow-dns, allow-localhost), without which a crash or a
// failed boot would cut every flow, DNS too.
func failActionOf(rules.Mode) failAction { return failOpen }

// beatState is the entry a pass of the decision loop writes at now, ns of
// CLOCK_MONOTONIC: the heartbeat and the fail action a of the mode in
// force.
func beatState(now uint64, a failAction) failState {
	return failState{Heartbeat: now, Action: a}
}

// failGapChecks are the doctor lines of the places where the fail state on
// Linux is weaker than the table of modes: known limits, not faults.
//
// watchdog is the unit's WatchdogSec.
func failGapChecks(watchdog time.Duration) []sensor.Check {
	gap := func(name, msg string) sensor.Check {
		return sensor.Check{Name: "fail state: " + name, Status: sensor.OK, Message: msg}
	}
	return []sensor.Check{
		gap("this release", "zoyya fails open in every mode while zoyyad is gone: "+
			"the strict modes close only with the allow list of DNS and localhost, which comes later"),
		gap("boot", "the network is open until zoyyad runs; zoyyad starts before the network is set up "+
			"and is ready only once its fail state is in force"),
		gap("failed start", "when zoyyad fails to start at boot, the network stays open in every mode"),
		gap("crash", "connections waiting for a decision when zoyyad ends are dropped, also in modes that fail open; "+
			"the program's own retry then passes"),
		gap("hang", "a hung zoyyad holds waiting connections until the systemd watchdog restarts it ("+watchdog.String()+")"),
		gap("containers", "connections of a container with its own network namespace are not held for a decision"),
	}
}
