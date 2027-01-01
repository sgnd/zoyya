package linux

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// failMapName is the map of the fail state: the fail action of the mode
// and the heartbeat of zoyyad's decision loop (bpf/sensor.c, fail_map).
const failMapName = "fail_map"

// failAfter is FAIL_AFTER of bpf/sensor.c: how old the heartbeat may be
// before the connect and send programs apply the fail action themselves.
const failAfter = 3 * time.Second

// failAction is the fail action of the mode, as the fail map holds it.
// failOpen is 0, the value of an entry nobody wrote.
type failAction uint32

const (
	failOpen   failAction = 0 // FAIL_OPEN
	failClosed failAction = 1 // FAIL_CLOSED
)

// The bits of the fail allow list (FAIL_ALLOW_* of bpf/sensor.c): what
// passes while the fail state is closed. 0 lets nothing pass.
const (
	allowLocalhost uint32 = 1 // loopback
	allowDNS       uint32 = 2 // port 53 of a resolver in failDNSMapName
)

// failDNSMapName holds the resolvers whose port 53 the fail allow list
// lets through (bpf/sensor.c, fail_dns).
const failDNSMapName = "fail_dns"

// maxFailResolvers is FAIL_DNS_KEYS of bpf/sensor.c.
const maxFailResolvers = 64

// failState mirrors struct fail_state of bpf/sensor.c, the one entry of the
// fail map.
type failState struct {
	Heartbeat uint64 // CLOCK_MONOTONIC ns of the decision loop's last pass; 0: never
	Action    failAction
	Allow     uint32 // allowLocalhost, allowDNS
}

// beatState is the entry a pass of the decision loop writes at now, ns of
// CLOCK_MONOTONIC: the heartbeat and the fail state f of the mode in
// force. A state that fails open needs no allow list, so it writes none.
func beatState(now uint64, f sensor.FailState) failState {
	if !f.Closed {
		return failState{Heartbeat: now, Action: failOpen}
	}
	var allow uint32
	if f.AllowLocalhost {
		allow |= allowLocalhost
	}
	if f.AllowDNS {
		allow |= allowDNS
	}
	return failState{Heartbeat: now, Action: failClosed, Allow: allow}
}

// errQueueDown: the queue ended in a strict mode, so the heartbeat is the
// drop state, and the beat fails so that the watchdog is not pinged.
var errQueueDown = errors.New("the queue ended in a strict mode: the fail map holds the drop state until zoyyad restarts")

// beatFor is the fail map's entry at now (ns of CLOCK_MONOTONIC) for the
// fail state f. While the queue is down in a strict mode it is the drop
// state: a heartbeat already older than failAfter, so the programs apply
// the fail action, with its allow list, at once; with the error
// errQueueDown. Otherwise it is beatState.
func beatFor(now uint64, f sensor.FailState, queueDown bool) (failState, error) {
	st := beatState(now, f)
	if !queueDown || !f.Closed {
		return st, nil
	}
	st.Heartbeat = 0 // never: older than failAfter however long the machine runs
	if old := uint64(2 * failAfter); now > old {
		st.Heartbeat = now - old
	}
	return st, errQueueDown
}

// undecided is the verdict of a running zoyyad on a queued flow nothing
// decided (no decider, past the deadline, an unreadable packet, a panic, a
// full backlog): the fail action of f, and a drop also while block-all waits
// for its confirmation (DropUndecided).
func undecided(f sensor.FailState) sensor.Verdict {
	if f.Closed || f.DropUndecided {
		return sensor.Drop
	}
	return sensor.Accept
}

// passesWhenFull tells whether the kernel's queue passes a packet it cannot
// queue (the queue full, or its socket's buffer): only in a mode that
// fails open. A strict mode drops it, so a stalled reader does not open
// the network; a reader that is gone falls to the bypass flag and then to
// the fail map, with its allow list.
func passesWhenFull(f sensor.FailState) bool { return !f.Closed }

// fullActionEvery is how often the queue reads the mode for the action of
// a full queue. A change out of a strict mode reaches the kernel within it:
// for that long a full queue still drops. A change into one does not wait
// for it: zoyyad closes the queue first (Sensor.CloseFull).
const fullActionEvery = 500 * time.Millisecond

// closeRequest asks the loop of followMode to set the queue to f now, and
// to answer on done.
type closeRequest struct {
	f       sensor.FailState
	key     string
	done    chan error    // buffered: the asker may have gone
	release chan struct{} // closed once the mode is in force
}

// followMode keeps the queue at the mode in force: current gives its fail
// state and the key of its table (tableState.key); from applied (the key
// the queue was opened with) it reads them every interval until ctx ends,
// and calls set (the full queue's action and the table) only when the key
// changes. A switch set cannot send goes
// to failed and is tried again on the next tick: the queue stays, since a
// queue that ends takes its table with it while zoyyad still beats, and
// every flow would then pass. A switch the kernel refuses comes back to
// the queue's reader, which keeps the queue and makes again true: the
// switch is then sent again on the next tick.
//
// A request on now is set at once and answered; the loop then waits for
// its release (the mode is in force) or closeHold. The key it names is the
// applied one, so the next tick puts the queue back to the mode in force
// when that mode did not come.
func followMode(ctx context.Context, every time.Duration, applied string,
	current func() (sensor.FailState, string), set func(sensor.FailState) error, failed func(error), again func() bool,
	now <-chan closeRequest) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-now:
			err := set(r.f)
			if err == nil {
				applied = r.key
			} else {
				failed(fmt.Errorf("closing the queue before a strict mode: %w", err))
			}
			r.done <- err
			// Until the mode is in force, the mode read would be the one
			// before: wait, so the next tick does not open the queue again.
			hold := time.NewTimer(closeHold)
			select {
			case <-r.release:
			case <-hold.C:
			case <-ctx.Done():
			}
			hold.Stop()
			continue
		case <-tk.C:
		}
		f, key := current()
		if key == applied && !again() {
			continue
		}
		if err := set(f); err != nil {
			failed(fmt.Errorf("setting the queue to the mode: %w", err))
			continue
		}
		applied = key
	}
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
		gap("strict modes", "silent-deny and block-all fail closed while zoyyad is gone: "+
			"3 seconds after its last heartbeat only the allow list of DNS and localhost passes, as allow-dns and allow-localhost say"),
		gap("way out", "to open a closed network without zoyyad, at the console: sudo rm -r "+service.PinFolder+
			" (detaches every program), and sudo nft delete table inet zoyya when zoyyad stopped in a strict mode left its table, or reboot; then fix or remove zoyyad"),
		gap("queue full", "a connection the kernel cannot queue, or zoyyad cannot hold, is dropped in silent-deny and block-all, "+
			"also loopback and DNS; it passes in silent-allow; "+
			"while block-all waits for its confirmation, the kernel's full queue follows the mode that comes back, and zoyyad drops what it cannot hold; a change into a strict mode sets the queue before the mode is in force, "+
			"and a change out of one reaches it within half a second; "+
			"a queue that ends in a strict mode holds the fail state at once and keeps its table, which drops new flows but the allow list, is started again up to 3 times, and otherwise stops the heartbeat so systemd restarts zoyyad"),
		gap("boot", "the network is open until zoyyad runs; zoyyad starts before the network is set up "+
			"and is ready only once its fail state is in force"),
		gap("failed start", "when zoyyad fails to start at boot, the network stays open in every mode; "+
			"a crash loop after it ran keeps a strict mode closed"),
		gap("crash", "connections waiting for a decision when zoyyad ends are dropped, also in modes that fail open; "+
			"the program's own retry then passes"),
		gap("hang", "a hung zoyyad holds waiting connections until the systemd watchdog restarts it ("+watchdog.String()+")"),
		gap("containers", "connections of a container with its own network namespace are not held for a decision"),
	}
}

// closeWait bounds how long CloseFull waits for the queue to take its
// switch, and closeHold how long the queue then waits for the mode to be
// in force before it follows the mode again: neither may hold a mode
// change for long when the queue is stuck.
const (
	closeWait = time.Second
	closeHold = 2 * time.Second
)
