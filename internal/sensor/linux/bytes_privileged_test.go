//go:build linux && privileged

package linux

import (
	"context"
	"sync"
	"testing"
	"time"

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
