package linux

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// This build fails open in every mode: no mode may make the programs deny
// while zoyyad is gone before the fail allow list exists, or a strict mode
// would cut DNS and every other flow at the first crash or failed boot.
func TestEveryModeFailsOpenInThisBuild(t *testing.T) {
	for _, m := range []rules.Mode{"", rules.ModeSilentAllow, rules.ModeAsk, rules.ModeSilentDeny, rules.ModeBlockAll, "unknown"} {
		if got := failActionOf(m); got != failOpen {
			t.Errorf("failActionOf(%q) = %d, want fail-open", m, got)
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
		"fail state: this release": "fails open in every mode",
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
