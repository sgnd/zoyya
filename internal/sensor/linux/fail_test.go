package linux

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// The fail state follows the mode: the strict modes close, and their
// fail allow list is exactly the switches that are on. A mode that fails
// open writes no allow list: it lets everything pass anyway.
func TestTheFailStateFollowsTheMode(t *testing.T) {
	for _, tt := range []struct {
		name string
		f    sensor.FailState
		want failState
	}{
		{"open", sensor.FailState{}, failState{Heartbeat: 7, Action: failOpen}},
		{"open ignores the switches", sensor.FailState{AllowDNS: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failOpen}},
		{"closed with nothing", sensor.FailState{Closed: true}, failState{Heartbeat: 7, Action: failClosed}},
		{"closed with localhost", sensor.FailState{Closed: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowLocalhost}},
		{"closed with dns", sensor.FailState{Closed: true, AllowDNS: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowDNS}},
		{"closed with both", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, failState{Heartbeat: 7, Action: failClosed, Allow: allowDNS | allowLocalhost}},
	} {
		if got := beatState(7, tt.f); got != tt.want {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
	// The values the programs read (bpf/sensor.c).
	if failOpen != 0 || failClosed != 1 || allowLocalhost != 1 || allowDNS != 2 {
		t.Fatal("the fail values differ from bpf/sensor.c")
	}
}

// A queued flow nothing decided (no decider, past the deadline, an
// unreadable packet, a panic, a full backlog) gets the fail action of the
// mode: dropped in a mode that fails closed, else accepted.
func TestAnUndecidedFlowGetsTheFailAction(t *testing.T) {
	if undecided(sensor.FailState{Closed: true}) != sensor.Drop || undecided(sensor.FailState{}) != sensor.Accept {
		t.Fatal("undecided does not follow the fail action")
	}
}

// The kernel's queue, full or past its socket's buffer, passes a packet
// only in a mode that fails open: a strict mode drops it.
func TestAFullKernelQueuePassesOnlyInAnOpenMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    sensor.FailState
		open bool
	}{
		{"silent-allow", sensor.FailState{}, true},
		{"silent-deny", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, false},
		{"block-all", sensor.FailState{Closed: true}, false},
	} {
		if got := passesWhenFull(tc.f); got != tc.open {
			t.Errorf("%s: passesWhenFull %v, want %v", tc.name, got, tc.open)
		}
	}
}

// doctor names each place where the fail state on Linux is weaker than the
// mode table promises, so no person takes a strict mode for a closed boot.
func TestFailGapsNameEveryGap(t *testing.T) {
	got := failGapChecks(service.WatchdogTimeout)
	want := map[string]string{
		"fail state: boot":         "open until zoyyad runs",
		"fail state: failed start": "stays open",
		"fail state: crash":        "dropped",
		"fail state: hang":         "watchdog",
		"fail state: containers":   "network namespace",
		"fail state: strict modes": "fail closed",
		"fail state: way out":      "sudo rm -r",
		"fail state: queue full":   "dropped in silent-deny and block-all",
	}
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		w, ok := want[c.Name]
		if !ok {
			t.Errorf("unexpected line %q", c.Name)
			continue
		}
		if c.Status != sensor.OK {
			t.Errorf("%s: status %d, want OK (a known limit, not a fault)", c.Name, c.Status)
		}
		if !strings.Contains(c.Message, w) {
			t.Errorf("%s: %q lacks %q", c.Name, c.Message, w)
		}
	}
}

// The hang line names the watchdog the unit sets, not a number of its own.
func TestTheHangLineNamesTheUnitsWatchdog(t *testing.T) {
	for _, c := range failGapChecks(7 * time.Second) {
		if c.Name == "fail state: hang" && !strings.Contains(c.Message, "(7s)") {
			t.Fatalf("hang: %q, want the watchdog 7s", c.Message)
		}
	}
	want := "(" + service.WatchdogTimeout.String() + ")"
	for _, c := range failGapChecks(service.WatchdogTimeout) {
		if c.Name == "fail state: hang" && !strings.Contains(c.Message, want) {
			t.Fatalf("hang: %q, want %s", c.Message, want)
		}
	}
	if !strings.Contains(service.Unit("/x"), "WatchdogSec="+"10s\n") {
		t.Fatal("the unit's WatchdogSec is not WatchdogTimeout")
	}
}
