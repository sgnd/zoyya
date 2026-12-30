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

// A change into a strict mode says, in the real run and the dry run, what
// it cuts, what stays, how the session comes in and every warning, one
// line each; any other change says none of it.
func TestAStrictModeSaysWhatItCutsAndWhatStays(t *testing.T) {
	strict := &api.StrictData{
		Cuts:  []string{"every new outgoing connection that no allow rule matches"},
		Stays: []string{"connections already open", "incoming connections"},
		Session: api.SessionData{Way: "tunnel", From: "100.64.0.1", Interface: "tailscale0", Tunnel: "tun",
			Program: "/usr/sbin/tailscaled", Kept: true},
		Warnings: []string{"a login that needs the network fails", "bad\x1b[31m"},
	}
	for _, d := range []api.ConfigSetData{
		{Key: "mode", OldValue: "silent-allow", Value: "silent-deny", Changed: true, Strict: strict},
		{Key: "mode", OldValue: "silent-allow", Value: "silent-deny", Changed: true, DryRun: true, Strict: strict},
	} {
		text := setText(d, nil)
		for _, want := range []string{
			"cuts: every new outgoing connection that no allow rule matches\n",
			"stays: connections already open, incoming connections\n",
			"your session: over SSH from 100.64.0.1 through the tun tunnel tailscale0 of /usr/sbin/tailscaled, which an allow rule keeps\n",
			"warning: a login that needs the network fails\n",
			"warning: bad?[31m\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("dry run %v: %q, without %q", d.DryRun, text, want)
			}
		}
	}
	if text := setText(api.ConfigSetData{Key: "retention", OldValue: "30d", Value: "60d", Changed: true}, nil); strings.Contains(text, "cuts:") {
		t.Errorf("another change says what it cuts: %q", text)
	}
	for way, want := range map[string]string{
		"local":   "on this machine",
		"network": "which a strict mode does not cut",
		"unknown": "not known: no look",
	} {
		if got := sessionText(api.SessionData{Way: way, Why: "no look"}); !strings.Contains(got, want) {
			t.Errorf("%s: %q, without %q", way, got, want)
		}
	}
}
