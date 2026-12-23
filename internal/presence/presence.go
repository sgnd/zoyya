// Package presence is the person check of zoyyad: before a change only a
// person may make, the daemon asks the operating system for a person's yes
// to that one change.
//
// The check runs in the daemon, never in the client: nothing in a request
// can carry a yes. On Linux (Linux) zoyyad asks polkit over the system bus
// for the caller's own process, with user interaction, under an action that
// needs an admin's password every time (auth_admin, never auth_admin_keep).
// polkit asks through the desktop's agent or the pkttyagent the command line
// starts on its terminal. polkit older than 125 answers yes for root without
// asking, so zoyyad does not use it there. Where polkit is usable it is the
// only check: no agent of polkit for the caller is a refusal. Only where
// polkit is absent, older than 125 or without zoyya's action, the check is a
// typed code on the caller's controlling terminal, which zoyyad reads from
// the terminal device itself, never from standard input. That is weaker: a
// program that can type into that terminal can answer it, and Describe says
// so for `status` and `doctor`.
//
// The package has no platform code but tty_linux.go; the parts of the
// system it reads come in through interfaces, so a test stands in for them.
package presence

import (
	"context"
	"errors"
	"time"
)

// Kind is how a person is checked on this machine.
type Kind string

const (
	// Polkit: an admin's password, typed into polkit's own agent.
	Polkit Kind = "polkit"
	// Terminal: a code typed on the caller's controlling terminal.
	Terminal Kind = "terminal"
	// None: no check runs, and every person-tier request is refused.
	None Kind = "none"
)

// Challenge is the one change a person is asked to confirm.
type Challenge struct {
	// ID is the request's id, and Digest the digest of its command and
	// canonical arguments: the yes is bound to both.
	ID     string
	Digest string
	// Command is the command's words, as the request names it.
	Command string
	// Text is the change in the daemon's words, never the client's: what
	// the person is shown.
	Text string
	// PID and UID are the caller's process and account, from the kernel.
	PID int32
	UID uint32
	// Accepted is when zoyyad accepted the connection. A process that
	// started after it cannot be the caller: its id was reused.
	Accepted time.Time
	// Prompt shows the person what to type, through the caller's
	// connection. nil: nothing can be shown, and no typed answer is asked.
	Prompt func(Prompt) error
}

// Prompt is what the command line prints on its terminal for the typed
// answer: the change in the daemon's words and the code to type.
type Prompt struct {
	Text string
	Code string
}

// Info is what `status` and `doctor` say of the person check.
type Info struct {
	Kind Kind
	// Stops and CannotStop say plainly what the check holds back on this
	// machine, and what it does not.
	Stops      string
	CannotStop string
	// Problem is why a stronger check is not used, or "".
	Problem string
}

// The refusals of a check. Each error Confirm returns wraps one of them,
// with the reason in its text.
var (
	// ErrRefused: the person, or polkit for them, said no.
	ErrRefused = errors.New("the person check said no")
	// ErrNoAnswer: no answer came before the deadline.
	ErrNoAnswer = errors.New("no person answered in time")
	// ErrNoCheck: no check could run for this caller.
	ErrNoCheck = errors.New("no person check could run")
	// ErrCallerGone: the caller's process ended, or its id now names another
	// process.
	ErrCallerGone = errors.New("the caller's process is gone")
)

// Checker is a person check. Confirm returns the kind of check that said
// yes, and a nil error only on that yes. Describe says what the check of
// this machine is now.
type Checker interface {
	Confirm(ctx context.Context, c Challenge) (Kind, error)
	Describe(ctx context.Context) Info
}

// Texts of Info, the same for every machine of a kind.
const (
	polkitStops      = "an AI agent, or a script, that cannot type an admin's password into polkit's prompt; with no polkit agent for the caller the change is refused, and no typed code is asked"
	polkitCannotStop = "a program that knows an admin's password and can answer polkit's prompt"
	terminalStops    = "a caller with an AI agent above it, and a caller with no terminal"
	terminalCannot   = "a program that can type into the caller's terminal: here the check is a typed code, not a password"
)
