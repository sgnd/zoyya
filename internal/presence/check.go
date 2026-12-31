package presence

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
)

// TTY is the caller's terminal, opened by zoyyad for reading only.
type TTY interface {
	// Flush drops what was typed before the prompt.
	Flush() error
	// ReadLine reads one line, at most MaxAnswer bytes, until deadline.
	ReadLine(deadline time.Time) (string, error)
	Close() error
}

// MaxAnswer bounds the typed answer.
const MaxAnswer = 64

// MaxText bounds the text of the change shown to the person, in bytes: a
// longer one is cut.
const MaxText = 512

// cutMark ends a text that was cut, so the person sees that there is more.
const cutMark = " [cut: there is more]"

// Linux is the person check of Linux: polkit when it is usable, else the
// typed code on the caller's terminal. Its parts are fields, so a test
// stands in for the system.
type Linux struct {
	Bus   Bus   // nil: no polkit
	Procs Procs // the caller's process
	// Boot is the time since boot, the clock /proc counts start times on.
	Boot func() (time.Duration, error)
	// OpenTTY opens the terminal at path, which must be the character
	// device nr. nil: no typed answer is asked.
	OpenTTY func(path string, nr uint64) (TTY, error)
	// HasAction says the file of ActionID is where polkit reads actions,
	// for Describe. nil: it is taken to be there.
	HasAction func() bool

	// busy lets one person check run at a time: a person answers one
	// prompt, and a second one would race for the same terminal.
	busy sync.Mutex
}

// Confirm runs the person check for c. See the package text for the order.
// The kind it returns is the check that was asked, also with a refusal;
// None when none was asked.
//
// Where polkit is usable (125 or newer, zoyya's action installed), it is the
// only check: when no agent of polkit answers for the caller, or the call
// fails, the call is refused and no typed code is asked. A person at a
// terminal gets polkit's terminal agent from zoyya, and a desktop has its
// own. The typed code is asked only where polkit is absent, too old or
// without zoyya's action.
func (l *Linux) Confirm(ctx context.Context, c Challenge) (Kind, error) {
	if !l.busy.TryLock() {
		return None, fmt.Errorf("%w: another person check is waiting for its answer", ErrNoCheck)
	}
	defer l.busy.Unlock()
	p, err := l.caller(c)
	if err != nil {
		return None, err
	}
	ok, why := l.polkitUsable(ctx)
	if !ok {
		return l.typed(ctx, c, p, why)
	}
	a, err := l.Bus.Check(ctx, Subject{PID: c.PID, Start: p.Start, UID: c.UID}, plainText(c.Text), c.ID)
	switch {
	case ctx.Err() != nil:
		return Polkit, ErrNoAnswer
	case errors.Is(err, ErrActionUnknown):
		return l.typed(ctx, c, p, "polkit does not know Zoyya's action "+ActionID)
	case err != nil:
		return Polkit, fmt.Errorf("%w: polkit did not answer", ErrNoCheck)
	case a.Authorized:
		return Polkit, l.still(c, p)
	case a.Challenge:
		return Polkit, fmt.Errorf("%w: no agent of polkit answered for the caller; run the command with sudo at a terminal, where Zoyya starts polkit's agent", ErrNoCheck)
	}
	return Polkit, fmt.Errorf("%w: polkit refused it", ErrRefused)
}

// caller reads the caller's process and checks it is the one that
// connected: a process that started after zoyyad accepted the connection
// has a reused id.
func (l *Linux) caller(c Challenge) (Proc, error) {
	if l.Procs == nil || l.Boot == nil {
		return Proc{}, fmt.Errorf("%w: the caller's process cannot be read", ErrNoCheck)
	}
	p, err := l.Procs.Proc(c.PID)
	if err != nil {
		return Proc{}, ErrCallerGone
	}
	now, err := l.Boot()
	if err != nil {
		return Proc{}, fmt.Errorf("%w: the clock cannot be read", ErrNoCheck)
	}
	if !startedBy(p, now, time.Since(c.Accepted)) {
		return Proc{}, fmt.Errorf("%w: its id now names a process that started after it connected", ErrCallerGone)
	}
	return p, nil
}

// still checks, after a yes, that the caller is the process that was
// checked: the same id and start time, still running.
func (l *Linux) still(c Challenge, p Proc) error {
	q, err := l.Procs.Proc(c.PID)
	if err != nil || q.Start != p.Start {
		return ErrCallerGone
	}
	return nil
}

// polkitUsable says whether polkit may be asked, or why not: it answers
// on the system bus, is 125 or newer, and has zoyya's action.
func (l *Linux) polkitUsable(ctx context.Context) (bool, string) {
	if l.Bus == nil {
		return false, "polkit is not on this system"
	}
	v, err := l.Bus.Version(ctx)
	switch {
	case err != nil:
		return false, "polkit does not answer on the system bus"
	case polkitVersion(v) < MinPolkit:
		return false, fmt.Sprintf("polkit %s is older than %d, which asks no password of root", plainText(v), MinPolkit)
	case l.HasAction != nil && !l.HasAction():
		return false, "polkit does not know Zoyya's action: " + PolicyFile + " is not installed where polkit reads actions"
	}
	return true, ""
}

// typed asks for a code on the caller's terminal, shown through its own
// connection. why is why polkit was not used; it goes into the refusal.
func (l *Linux) typed(ctx context.Context, c Challenge, p Proc, why string) (Kind, error) {
	path, ok := ttyPath(p.TTY)
	switch {
	case p.TTY == 0:
		return None, fmt.Errorf("%w: %s, and the caller has no terminal", ErrNoCheck, why)
	case !ok:
		return None, fmt.Errorf("%w: %s, and the caller's terminal is not one zoyyad reads", ErrNoCheck, why)
	case l.OpenTTY == nil || c.Prompt == nil:
		return None, fmt.Errorf("%w: %s, and no typed answer can be asked", ErrNoCheck, why)
	}
	t, err := l.OpenTTY(path, p.TTY)
	if err != nil {
		return None, fmt.Errorf("%w: %s, and the caller's terminal does not open", ErrNoCheck, why)
	}
	defer t.Close()
	if err := t.Flush(); err != nil {
		return None, fmt.Errorf("%w: the caller's terminal cannot be flushed", ErrNoCheck)
	}
	code, err := newCode()
	if err != nil {
		return None, fmt.Errorf("%w: no code could be made", ErrNoCheck)
	}
	if err := c.Prompt(Prompt{Text: plainText(c.Text), Code: code}); err != nil {
		return Terminal, ErrCallerGone
	}
	deadline := time.Now().Add(time.Minute)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}
	line, err := t.ReadLine(deadline)
	switch {
	case ctx.Err() != nil, errors.Is(err, ErrDeadline):
		return Terminal, ErrNoAnswer
	case err != nil:
		return Terminal, fmt.Errorf("%w: the caller's terminal closed", ErrRefused)
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(line)), []byte(code)) != 1 {
		return Terminal, fmt.Errorf("%w: the typed code is not the one shown", ErrRefused)
	}
	return Terminal, l.still(c, p)
}

// ErrDeadline is what a TTY's ReadLine returns when the deadline passes.
var ErrDeadline = errors.New("the deadline passed")

// codeLetters are the letters of a code: no 0, O, 1, l or I, which look
// alike.
const codeLetters = "23456789abcdefghjkmnpqrstuvwxyz"

// newCode is a code of 6 letters from the system's secure random source.
func newCode() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeLetters[int(b[i])%len(codeLetters)]
	}
	return string(b[:]), nil
}

// plainText makes a text safe to show on a terminal and in polkit's
// prompt: a control character becomes a question mark, and the text is cut
// to MaxText bytes on a whole character, cutMark included.
func plainText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
	if len(s) <= MaxText {
		return s
	}
	cut := MaxText - len(cutMark)
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + cutMark
}

func utf8RuneStart(b byte) bool { return b&0xc0 != 0x80 }

// Describe says what the person check of this machine is now.
func (l *Linux) Describe(ctx context.Context) Info {
	ok, why := l.polkitUsable(ctx)
	switch {
	case ok:
		return Info{Kind: Polkit, Stops: polkitStops, CannotStop: polkitCannotStop}
	case l.OpenTTY == nil:
		return Info{Kind: None, Stops: "every person-tier change: none can be confirmed", CannotStop: "nothing", Problem: why}
	}
	return Info{Kind: Terminal, Stops: terminalStops, CannotStop: terminalCannot, Problem: why}
}
