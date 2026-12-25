package linux

import (
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Beat writes the heartbeat of zoyyad's decision loop into the fail map,
// with the fail action of the mode in force. Only the decision loop calls it, after
// each pass, so a loop that is stuck stops the heartbeat even while every
// other goroutine of zoyyad runs, and the programs then apply the fail
// action after failAfter. Before the programs are loaded, and after Run
// ended, it does nothing: the pinned map keeps the last heartbeat, which
// then ages.
func (s *Sensor) Beat() error {
	a := failActionOf(s.mode()) // before mu: mode takes it too
	s.mu.Lock()
	defer s.mu.Unlock() // Run closes the map only after it took live away under mu
	if s.live == nil {
		return nil
	}
	return writeBeat(s.live.fail, a)
}

// writeBeat writes the fail map's entry for this instant, with the fail
// action a.
func writeBeat(m *ebpf.Map, a failAction) error {
	var ts unix.Timespec
	// The programs read bpf_ktime_get_ns, which is CLOCK_MONOTONIC.
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return fmt.Errorf("reading the monotonic clock: %w", err)
	}
	if err := m.Put(uint32(0), beatState(uint64(ts.Nano()), a)); err != nil {
		return fmt.Errorf("writing the heartbeat: %w", err)
	}
	return nil
}
