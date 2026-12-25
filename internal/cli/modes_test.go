package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
)

// A set that turns block-all on says it goes back by itself, when, and the
// command that confirms it; status says the same while it waits.
func TestBlockAllThatWaitsSaysHowToConfirmIt(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 1, 0, 0, time.UTC)
	w := &api.ModeWait{To: "silent-allow", At: at}
	text := setText(api.ConfigSetData{Key: "mode", OldValue: "silent-allow", Value: "block-all", Changed: true, Waits: w}, nil)
	for _, want := range []string{"mode: silent-allow -> block-all", "goes back to silent-allow", "60 seconds",
		"sudo zoyya config set mode block-all"} {
		if !strings.Contains(text, want) {
			t.Errorf("config set says %q, without %q", text, want)
		}
	}
	if text := setText(api.ConfigSetData{Key: "mode", OldValue: "block-all", Value: "block-all", Changed: true}, nil); strings.Contains(text, "goes back") {
		t.Errorf("a confirmation says it goes back: %q", text)
	}
	st := statusText("dev", api.StatusData{Mode: "block-all", FailAction: "open", Waits: w})
	for _, want := range []string{"mode     block-all", "goes back to silent-allow at " + at.Local().Format(time.TimeOnly),
		"sudo zoyya config set mode block-all"} {
		if !strings.Contains(st, want) {
			t.Errorf("status says %q, without %q", st, want)
		}
	}
}

// The fail action of a closed mode says what passes: the allow list.
func TestTheClosedFailActionNamesItsAllowList(t *testing.T) {
	st := statusText("dev", api.StatusData{Mode: "silent-deny", FailAction: "closed"})
	if !strings.Contains(st, "only DNS and localhost pass") {
		t.Errorf("status says %q", st)
	}
}
