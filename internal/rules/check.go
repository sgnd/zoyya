package rules

import (
	"strings"
	"time"
)

// NoteKind names one thing `rule check` says about a rule.
type NoteKind string

// The notes of Check.
const (
	// NoteUnknownProgram: a deny or ask rule by program also stops the flows
	// whose program zoyyad cannot prove, because an unknown program matches
	// every rule that denies by program.
	NoteUnknownProgram NoteKind = "unknown-program"
	// NoteUnknownAccount: a deny or ask rule by account also stops the flows
	// whose account zoyyad does not know, for the same reason.
	NoteUnknownAccount NoteKind = "unknown-account"
	// NoteSignerNoMatch: a rule pinned to a signer matches no program on
	// Linux, which has no common code signing.
	NoteSignerNoMatch NoteKind = "signer-no-match"
	// NoteKernelAllow: an allow for the program kernel lets every UDP tunnel
	// and every mounted network file server pass.
	NoteKernelAllow NoteKind = "kernel-allow"
	// NoteEnded: the rule's end time has passed, so it no longer applies.
	NoteEnded NoteKind = "ended"
)

// Note is one line of `rule check` about the rule at Number of its set.
type Note struct {
	Number int      `json:"number"`
	Kind   NoteKind `json:"kind"`
	Text   string   `json:"text"`
}

var noteText = map[NoteKind]string{
	NoteUnknownProgram: "it denies by program, so it also stops every flow whose program zoyyad cannot prove " +
		"(`zoyya doctor` counts them by cause)",
	NoteUnknownAccount: "it denies by account, so it also stops every flow whose account zoyyad does not know, " +
		"such as one it could not join to a process",
	NoteSignerNoMatch: "it is pinned to a signer, and Linux has no common code signing, so it matches no program here",
	NoteKernelAllow:   "it allows the program kernel, which lets every UDP tunnel and every mounted network file server pass",
	NoteEnded:         "its end time has passed, so it no longer applies",
}

// Check lists what `rule check` says about the rules of s that are on, in
// file order, for the system goos (runtime.GOOS). It reads nothing but s and
// the clock, so it serves the rules in force and a file alike.
func Check(s Set, now time.Time, goos string) []Note {
	notes := []Note{}
	add := func(n int, k NoteKind) { notes = append(notes, Note{Number: n, Kind: k, Text: noteText[k]}) }
	for i := range s.Rules {
		r := &s.Rules[i]
		n := i + 1
		if r.Off {
			continue
		}
		byProgram := r.Program != "" && r.Program != "*" || r.Group != ""
		if goos == "linux" && strings.HasPrefix(r.Identity, "signer:") {
			add(n, NoteSignerNoMatch)
		}
		if byProgram && (r.Action == ActionDeny || r.Action == ActionAsk) {
			add(n, NoteUnknownProgram)
		}
		if r.Account != "" && (r.Action == ActionDeny || r.Action == ActionAsk) {
			add(n, NoteUnknownAccount)
		}
		if r.Program == "kernel" && r.Action == ActionAllow {
			add(n, NoteKernelAllow)
		}
		if r.Expires.Kind == ExpiresAt && !r.Expires.End.After(now) {
			add(n, NoteEnded)
		}
	}
	return notes
}
