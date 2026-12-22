package linux

import (
	"errors"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// lastConnect is curl's connect to 192.0.2.1:443 at 20 s after boot, as
// the sock map holds it.
func lastConnect() connEvent {
	e := connEvent{StartBoottime: 12_340_000_000, Cookie: 99, Netns: 4026531840, Time: 20_000_000_000,
		ExeIno: 30, ExeDev: 8<<20 | 1, Tgid: 42, Family: afInet, Protocol: 17, Kind: connConnect}
	copy(e.Addr[:], []byte{192, 0, 2, 1})
	e.Port = [4]byte{0x01, 0xbb} // 443
	return e
}

// The socket of the sock map's entry, with the program of its last
// connect: proven while the process runs the program it connected with,
// at any age of the connect; unknown once the process ran exec at or after
// the connect, or has no exec entry now.
func TestSocketOf(t *testing.T) {
	host := fakeProcs{
		procs: map[uint32]fakeProc{42: {exe: exeAt("/usr/bin/curl", curlID, 12_340_000_000/sensor.TickNS)}},
		files: map[string]sensor.FileID{"/usr/bin/curl": curlID},
	}
	connected := sockEntry{Netns: 4026531840, Created: 19_000_000_000, Last: lastConnect()}
	oldConnect := connected
	oldConnect.Last.Time = 1 // a connect right after boot: no time limit
	tests := []struct {
		name  string
		entry sockEntry
		exec  *execEntry
		why   sensor.Why
	}{
		{"exec before the connect", connected, &execEntry{Time: 15_000_000_000}, sensor.WhyProven},
		{"an entry the seed wrote (no time)", connected, &execEntry{}, sensor.WhyProven},
		{"a connect of any age", oldConnect, &execEntry{}, sensor.WhyProven},
		{"exec after the connect", connected, &execEntry{Time: 25_000_000_000}, sensor.WhyExecSince},
		{"exec at the connect's time", connected, &execEntry{Time: 20_000_000_000}, sensor.WhyExecSince},
		{"no exec entry now", connected, nil, sensor.WhyNoExecRecord},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := socketOf(host, 99, tt.entry, tt.exec)
			if err != nil {
				t.Fatal(err)
			}
			if s.Cookie != 99 || s.Netns != 4026531840 || !s.Created || !s.Connected {
				t.Fatalf("socket %+v", s)
			}
			last := s.Last
			if last.Process.PID != 42 || last.Port != 443 || last.IP.String() != "192.0.2.1" || last.Protocol != 17 || last.Send {
				t.Fatalf("last connect %+v", last)
			}
			if last.Program.Why != tt.why || (last.Program.Path == "/usr/bin/curl") != (tt.why == sensor.WhyProven) {
				t.Fatalf("program %+v, want why %v", last.Program, tt.why)
			}
		})
	}
}

// A socket that was made and never connected has no last connect; one
// that a connect put in the map has no creation.
func TestSocketOfWithoutAConnectOrACreation(t *testing.T) {
	s, err := socketOf(fakeProcs{}, 99, sockEntry{Netns: 7, Created: 5}, nil)
	if err != nil || !s.Created || s.Connected || s.Netns != 7 || s.Last.Process.PID != 0 {
		t.Fatalf("made, not connected: %+v, %v", s, err)
	}
	s, err = socketOf(fakeProcs{}, 99, sockEntry{Netns: 7, Last: lastConnect()}, nil)
	if err != nil || s.Created || !s.Connected {
		t.Fatalf("known from its connect: %+v, %v", s, err)
	}
	bad := sockEntry{Last: lastConnect()}
	bad.Last.Kind = 9
	if s, err := socketOf(fakeProcs{}, 99, bad, nil); err == nil {
		t.Fatalf("a last connect of an unknown kind gave %+v", s)
	}
}

// An entry whose last connect names another socket was read while an
// update reused it: it gives an error, never that connect's owner.
func TestSocketOfATornEntry(t *testing.T) {
	host := fakeProcs{
		procs: map[uint32]fakeProc{42: {exe: exeAt("/usr/bin/curl", curlID, 12_340_000_000/sensor.TickNS)}},
		files: map[string]sensor.FileID{"/usr/bin/curl": curlID},
	}
	e := sockEntry{Netns: 4026531840, Created: 19_000_000_000, Last: lastConnect()} // the connect of socket 99
	if s, err := socketOf(host, 100, e, &execEntry{}); !errors.Is(err, errTornEntry) {
		t.Fatalf("socket 100 with socket 99's connect: %+v, %v", s, err)
	}
}
