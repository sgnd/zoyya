package linux

import "time"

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

// beatState is the entry a pass of the decision loop writes at now, ns of
// CLOCK_MONOTONIC: the heartbeat, and the fail action of silent-allow, the
// only mode this build runs.
func beatState(now uint64) failState {
	return failState{Heartbeat: now, Action: failOpen}
}
