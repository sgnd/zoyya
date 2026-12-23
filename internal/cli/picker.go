package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
)

// The picker is zoyya alone, typed by a person at a terminal: a short menu in
// plain words. Each choice is a real command, printed in full before it runs,
// so the person learns the command. It runs only what the person chose, and
// opens only for a person (Env.IsPerson): an agent, a script or a pipe never
// reaches it.

// KeyKind is what a key press means to the picker.
type KeyKind int

const (
	// KeyOther is a key the picker does not use; it is ignored.
	KeyOther KeyKind = iota
	KeyUp
	KeyDown
	// KeyDigit picks a line by its number; only KeyEnter runs it.
	KeyDigit
	KeyEnter
	// KeyLeave is Escape, q, Ctrl-C or Ctrl-D: leave and run nothing.
	KeyLeave
)

// Key is one key press.
type Key struct {
	Kind  KeyKind
	Digit int // 1 to 9, for KeyDigit
}

// Keys reads the keys a person presses at the terminal.
type Keys interface {
	// Next waits for the next key. It ends with an error when ctx ends or
	// the terminal closes.
	Next(ctx context.Context) (Key, error)
	// InPlace reports whether keys arrive one by one and nothing echoes
	// them, so the picker can redraw the line of the current choice.
	InPlace() bool
	// Close gives the terminal back as it was. A second call does nothing.
	Close() error
}

// pickChoice is one line of the picker: what it does in plain words, the
// words of the command it runs, after "zoyya", and whether that run needs
// admin rights. The command checks admin rights itself when it runs; the mark
// only tells the person before choosing.
type pickChoice struct {
	label string
	args  []string
	admin bool
}

// pickChoices are the lines of the picker. Each runs a built command, the
// admin mark agrees with the tier table and with a run without admin rights
// (tests pin both), and the first is read tier: Enter at once only looks.
var pickChoices = []pickChoice{
	{"See the state of zoyya", []string{"status"}, false},
	{"Install the service", []string{"service", "install"}, true},
	{"Watch connections as they happen", []string{"connection", "list", "--follow"}, false},
	{"See which programs connected", []string{"connection", "list", "--group", "program"}, false},
	// config set with no value prints the values and changes nothing.
	{"See the modes zoyya can run in", []string{"config", "set", "mode"}, false},
	{"Check the install for problems", []string{"doctor"}, false},
	{"Show every command", []string{"--help"}, false},
}

// command is the choice as the person would type it.
func (p pickChoice) command() string { return "zoyya " + strings.Join(p.args, " ") }

// title is the label the menu shows, with "(needs admin rights)" when the
// run needs them.
func (p pickChoice) title() string {
	if p.admin {
		return p.label + " (needs admin rights)"
	}
	return p.label
}

const (
	pickIntro   = "What do you want to do? Each choice runs the command under it."
	pickHowRaw  = "Choose with the arrow keys or a number, then press Enter. Press q or Esc to leave."
	pickHowLine = "Type a number and press Enter. Press Enter alone or q to leave."
	pickNothing = "Nothing was run."
	// defaultWidth is the width of a terminal whose width is not known.
	defaultWidth = 80
	// minWidth keeps the layout sane on a terminal that reports nonsense.
	minWidth = 20
)

// pick runs the picker: the menu, then the command the person chose, with
// the person's terminal and output. It returns the exit code of that
// command, or 0 when the person left.
func (r router) pick(env Env, keys Keys) int {
	ctx, cancel := env.interrupt()
	i, err := choose(ctx, keys, env.Stdout, pickWidth(env))
	cancel()
	// The terminal is given back before anything runs: a command that
	// follows new lines ends on Ctrl-C the way it does when typed.
	_ = keys.Close()
	if err != nil {
		fmt.Fprintf(env.Stdout, "\n%s\n", pickNothing)
		if errors.Is(err, errLeft) || errors.Is(err, context.Canceled) {
			return out.ExitOK
		}
		oe := out.Errf(out.Cancelled, "run zoyya again", "using the terminal: %s", plain(err.Error()))
		fmt.Fprintf(env.Stderr, "zoyya: %s: %s\nhint: %s\n", oe.Code, oe.Message, oe.Hint)
		return oe.Exit
	}
	c := pickChoices[i]
	fmt.Fprintf(env.Stdout, "\nRunning: %s\n\n", c.command())
	return r.run(c.args, env)
}

// openPicker takes the terminal for the picker, or returns nil when the
// picker does not open: the caller is not a person, the output is not a
// terminal, -o was given, or the terminal cannot be read.
func (r router) openPicker(env Env, format string) Keys {
	if !env.StdoutIsTerminal || format != "" || !env.IsPerson() || env.OpenKeys == nil || r.tree != root {
		return nil
	}
	keys, err := env.OpenKeys()
	if err != nil || keys == nil {
		return nil
	}
	return keys
}

// pickWidth is the terminal's width in columns, within sane bounds.
func pickWidth(env Env) int {
	w := 0
	if env.Width != nil {
		w = env.Width()
	}
	if w <= 0 {
		return defaultWidth
	}
	return max(w, minWidth)
}

// errLeft is a person who left the picker with Escape, q, Ctrl-C or Ctrl-D.
var errLeft = errors.New("left the picker")

// choose draws the menu and reads keys until the person runs a choice or
// leaves. It returns the index of the choice. Every line it writes is ASCII
// and at most width-1 columns, so a plain terminal in any locale shows it,
// and the line of the current choice is redrawn with a carriage return
// alone: no colour and no cursor code.
func choose(ctx context.Context, keys Keys, w io.Writer, width int) (int, error) {
	limit := width - 1
	var b strings.Builder
	b.WriteString(wrap(pickIntro, limit, "") + "\n\n")
	for i, c := range pickChoices {
		b.WriteString(wrap(fmt.Sprintf("  %d  %s", i+1, c.title()), limit, "     ") + "\n")
		b.WriteString(wrap("     "+c.command(), limit, "       ") + "\n")
	}
	inPlace := keys.InPlace()
	how := pickHowLine
	if inPlace {
		how = pickHowRaw
	}
	b.WriteString("\n" + wrap(how, limit, "") + "\n")
	at := 0
	// Every line of the current choice is padded to the longest, so a
	// redraw leaves nothing of the line before it.
	pad := 0
	for i := range pickChoices {
		pad = max(pad, len(choiceLine(i, limit)))
	}
	line := func() string { return "\r" + fmt.Sprintf("%-*s", pad, choiceLine(at, limit)) }
	if inPlace {
		b.WriteString(line()[1:])
	} else {
		b.WriteString("> ")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return 0, err
	}
	picked := false // line mode: the line typed so far named a choice
	for {
		k, err := keys.Next(ctx)
		if err != nil {
			if inPlace {
				_, _ = io.WriteString(w, "\n")
			}
			return 0, err
		}
		moved := true
		switch k.Kind {
		case KeyUp:
			at = (at + len(pickChoices) - 1) % len(pickChoices)
		case KeyDown:
			at = (at + 1) % len(pickChoices)
		case KeyDigit:
			if k.Digit < 1 || k.Digit > len(pickChoices) {
				moved, picked = false, false
				break
			}
			at, picked = k.Digit-1, true
		case KeyEnter:
			if inPlace {
				_, err := io.WriteString(w, "\n")
				return at, err
			}
			if picked {
				return at, nil
			}
			// A line without a number of the menu: ask again.
			if _, err := fmt.Fprintf(w, "Type a number from 1 to %d.\n> ", len(pickChoices)); err != nil {
				return 0, err
			}
			moved = false
		case KeyLeave:
			if inPlace {
				_, _ = io.WriteString(w, "\n")
			}
			return 0, errLeft
		default:
			moved, picked = false, false
		}
		if moved && inPlace {
			if _, err := io.WriteString(w, line()); err != nil {
				return 0, err
			}
		}
	}
}

// choiceLine is the line of the current choice, made to fit one line: the
// admin mark goes first, as the menu above shows it in full, then the label
// is cut.
func choiceLine(i, limit int) string {
	s := fmt.Sprintf("> %d  %s", i+1, pickChoices[i].title())
	if len(s) > limit {
		s = fmt.Sprintf("> %d  %s", i+1, pickChoices[i].label)
	}
	if len(s) > limit {
		s = s[:max(limit-3, 0)] + "..."
	}
	return s
}

// wrap breaks s into lines of at most limit columns at spaces after its
// leading spaces; each line after the first starts with indent. A word longer
// than a line stays whole.
func wrap(s string, limit int, indent string) string {
	var lines []string
	for len(s) > limit {
		lead := len(s) - len(strings.TrimLeft(s, " "))
		cut := strings.LastIndexByte(s[:limit+1], ' ')
		if cut <= lead {
			// One word fills the line: break after it, if anything follows.
			next := strings.IndexByte(s[lead:], ' ')
			if next < 0 {
				break
			}
			cut = lead + next
		}
		lines = append(lines, strings.TrimRight(s[:cut], " "))
		s = indent + strings.TrimLeft(s[cut:], " ")
		if strings.TrimSpace(s) == "" {
			s = ""
			break
		}
	}
	if s != "" {
		lines = append(lines, s)
	}
	return strings.Join(lines, "\n")
}
