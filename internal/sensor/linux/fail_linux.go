package linux

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

// Beat writes the heartbeat of zoyyad's decision loop into the fail map,
// with the fail state of the mode in force, and, at most every
// resolversEvery, the resolvers of the fail allow list. Only the decision
// loop calls it, after each pass, so a loop that is stuck stops the
// heartbeat even while every other goroutine of zoyyad runs, and the
// programs then apply the fail action after failAfter. Before the programs
// are loaded, and after Run ended, it does nothing: the pinned map keeps
// the last heartbeat, which then ages.
func (s *Sensor) Beat() error {
	f := s.failState() // before mu: failState takes it too
	s.mu.Lock()
	defer s.mu.Unlock() // Run closes the maps only after it took live away under mu
	if s.live == nil {
		return nil
	}
	var dnsErr error
	if now := time.Now(); now.Sub(s.live.failDNSAt) >= resolversEvery {
		s.live.failDNSAt = now
		dnsErr = syncFailDNS(s.live.failDNS, s.failResolvers())
	}
	down := s.queueDown.Load()
	beatErr := writeBeat(s.live.fail, f, down || s.queueAbsent.Load())
	if !down && errors.Is(beatErr, errQueueDown) {
		beatErr = nil // a queue that never started: hold the mode, keep zoyyad up
	}
	return errors.Join(beatErr, dnsErr)
}

// writeBeat writes the fail map's entry for this instant, with the fail
// state f.
//
// queueDown writes the drop state (beatFor) and returns errQueueDown once
// it is written.
func writeBeat(m *ebpf.Map, f sensor.FailState, queueDown bool) error {
	var ts unix.Timespec
	// The programs read bpf_ktime_get_ns, which is CLOCK_MONOTONIC.
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return fmt.Errorf("reading the monotonic clock: %w", err)
	}
	st, down := beatFor(uint64(ts.Nano()), f, queueDown)
	if err := m.Put(uint32(0), st); err != nil {
		return fmt.Errorf("writing the heartbeat: %w", err)
	}
	return down
}

// writeDrop writes the drop state at once when the queue went down in a
// strict mode, before its table goes: the programs then hold the mode
// until the queue runs again or zoyyad restarts.
func (s *Sensor) writeDrop() error {
	f := s.failState() // before mu: failState takes it too
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil || !f.Closed {
		return nil
	}
	if err := writeBeat(s.live.fail, f, true); !errors.Is(err, errQueueDown) {
		return err
	}
	return nil
}

// writeOpen sets the fail map open with a fresh heartbeat: the hooks then
// allow, also once the heartbeat is stale, until zoyyad writes it again.
// It is the way out a person takes by disabling the unit before a stop.
func (s *Sensor) writeOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		return nil
	}
	return writeBeat(s.live.fail, sensor.FailState{}, false)
}

// failResolvers are the resolvers whose port 53 the fail allow list holds:
// the sensor's own (a test's), else the ones the machine is configured to
// use.
func (s *Sensor) failResolvers() []netip.Addr {
	if s.resolvers != nil {
		return s.resolvers
	}
	return readResolvers(resolverFiles)
}

// syncFailDNS makes the fail allow list's resolvers addrs: it adds the new
// ones before it removes the ones that went, so a resolver that stays never
// leaves the map. At most maxFailResolvers are kept; an IPv4-mapped address
// is kept as IPv4, as the programs look it up.
func syncFailDNS(m *ebpf.Map, addrs []netip.Addr) error {
	want := map[dnsResolver]bool{}
	for _, a := range addrs {
		if len(want) == maxFailResolvers {
			break
		}
		want[resolverKey(a)] = true
	}
	var errs []error
	for k := range want {
		if err := m.Put(k, uint8(1)); err != nil {
			errs = append(errs, err)
		}
	}
	var k dnsResolver
	var gone []dnsResolver
	it := m.Iterate()
	for it.Next(&k, new(uint8)) {
		if !want[k] {
			gone = append(gone, k)
		}
	}
	errs = append(errs, it.Err())
	for _, k := range gone {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("writing the resolvers of the fail allow list: %w", err)
	}
	return nil
}
