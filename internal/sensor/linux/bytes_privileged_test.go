//go:build linux && privileged

package linux

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// trafficSink keeps the events and the byte counts the sensor gives.
type trafficSink struct {
	chanSink
	mu  sync.Mutex
	got []sensor.Traffic
}

func (s *trafficSink) Traffic(ts []sensor.Traffic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, ts...)
}

// The bytes a client's sockets send and receive are counted in the kernel
// and given to the sink with the client's own program and account, at the
// latest when the sensor stops.
func TestTheBytesOfASocketCountForItsProgram(t *testing.T) {
	path, cg := testCgroup(t)
	sink := &trafficSink{chanSink: make(chanSink, 256)}
	s := New(Options{Cgroup: path})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, sink) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-errc; err != nil {
				t.Errorf("the sensor: %v", err)
			}
		}
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(10 * time.Second)
	for !attached(s) {
		if time.Now().After(deadline) {
			t.Fatalf("the programs were not attached: %+v", s.Checks())
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	off := s.namesOff
	s.mu.Unlock()
	if off != nil {
		skipWithout(t, "dns_programs", off.Error())
	}
	res := client(t, cg, "connect", 0)
	ev := eventsOf(t, sink.chanSink, res.PID, 1)[0]
	stop() // the last read of the counts
	var up, down uint64
	sink.mu.Lock()
	for _, tr := range sink.got {
		if tr.Program.Display(tr.Comm) == ev.Program.Display(ev.Comm) && tr.UID == ev.UID {
			up += tr.Up
			down += tr.Down
		}
	}
	n := len(sink.got)
	sink.mu.Unlock()
	if up == 0 || down == 0 {
		t.Fatalf("the client's sockets sent %d and received %d bytes in %d counts; want both above 0", up, down, n)
	}
}

// pingBytes runs a sensor, sends pings to the fail address from a client,
// with the standing deny map holding deny when given, and returns the
// bytes the sensor counted up for the cgroup's sockets.
func pingBytes(t *testing.T, path string, cg *os.File, deny []rules.StandingEntry) (up uint64, probe map[string]string) {
	t.Helper()
	pins := pinRoot(t)
	sink := &trafficSink{chanSink: make(chanSink, 256)}
	stop := startPinnedWith(t, New(Options{Cgroup: path, Pins: pins}), sink)
	m4, m6 := pinnedStanding(t, pins)
	if err := syncStanding(m4, m6, deny); err != nil {
		t.Fatal(err)
	}
	probe = client(t, cg, "pingprobe", 0).Probe
	stop() // the last read of the counts
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, tr := range sink.got {
		up += tr.Up
	}
	return up, probe
}

// A packet the egress program drops never left, so it adds no bytes: a
// ping the standing deny map denies counts nothing up, while the same
// ping with the map empty does.
func TestADroppedPacketAddsNoBytes(t *testing.T) {
	path, cg := testCgroup(t)
	up, probe := pingBytes(t, path, cg, nil)
	if up == 0 {
		t.Fatalf("pings with nothing denied counted no bytes up (probe %v); the test sees nothing", probe)
	}
	up, probe = pingBytes(t, path, cg, []rules.StandingEntry{icmpDeny("192.0.2.0/24")})
	for k, v := range probe {
		if v == "ok" {
			t.Fatalf("%s got a reply while ICMP was denied", k)
		}
	}
	if up != 0 {
		t.Fatalf("denied pings counted %d bytes up; want 0 (probe %v)", up, probe)
	}
}
