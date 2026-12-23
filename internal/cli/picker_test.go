package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

// fakeKeys hands the picker a fixed list of keys, then the error end (or,
// with no end, a closed terminal).
type fakeKeys struct {
	keys    []Key
	end     error
	inPlace bool
	closed  int
}

func (f *fakeKeys) Next(ctx context.Context) (Key, error) {
	if err := ctx.Err(); err != nil {
		return Key{}, err
	}
	if len(f.keys) == 0 {
		if f.end != nil {
			return Key{}, f.end
		}
		return Key{}, errors.New("no more keys")
	}
	k := f.keys[0]
	f.keys = f.keys[1:]
	return k, nil
}

func (f *fakeKeys) InPlace() bool { return f.inPlace }
func (f *fakeKeys) Close() error  { f.closed++; return nil }

func digit(n int) Key { return Key{Kind: KeyDigit, Digit: n} }

var (
	keyUp    = Key{Kind: KeyUp}
	keyDown  = Key{Kind: KeyDown}
	keyEnter = Key{Kind: KeyEnter}
	keyLeave = Key{Kind: KeyLeave}
	keyOther = Key{Kind: KeyOther}
)

// orderWriter records, when "Running:" is written, whether the terminal was
// given back already.
type orderWriter struct {
	bytes.Buffer
	keys          *fakeKeys
	closedAtStart int
}

func (w *orderWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("Running:")) {
		w.closedAtStart = w.keys.closed
	}
	return w.Buffer.Write(p)
}

type picked struct {
	code          int
	stdout        string
	stderr        string
	opened        int
	closed        int
	closedAtStart int
}

// pickWith runs zoyya alone as a person at a terminal that sends keys.
func pickWith(t *testing.T, keys *fakeKeys, width int) picked {
	t.Helper()
	o := &orderWriter{keys: keys, closedAtStart: -1}
	var e bytes.Buffer
	opened := 0
	code := Run(nil, Env{
		Stdout: o, Stderr: &e, Version: "9.9.9", StdoutIsTerminal: true,
		Caller:   func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		OpenKeys: func() (Keys, error) { opened++; return keys, nil },
		Width:    func() int { return width },
	})
	return picked{code, o.String(), e.String(), opened, keys.closed, o.closedAtStart}
}

// The picker opens for a person at a terminal only. An agent, a pipe and -o
// get the state of zoyya; a script or a caller zoyya could not place gets the
// help; none of them takes the terminal.
func TestThePickerOpensOnlyForAPersonAtATerminal(t *testing.T) {
	for _, tt := range []struct {
		name     string
		kind     caller.Kind
		terminal bool
		args     []string
		want     string // "picker", "status" or "help"
	}{
		{"person at a terminal", caller.Person, true, nil, "picker"},
		{"agent at a terminal", caller.Agent, true, nil, "status"},
		{"script at a terminal", caller.Script, true, nil, "help"},
		{"unknown caller at a terminal", caller.Unknown, true, nil, "help"},
		{"person, output piped", caller.Person, false, nil, "status"},
		{"person with -o json", caller.Person, true, []string{"-o", "json"}, "status"},
		{"person with -o text", caller.Person, true, []string{"-o", "text"}, "status"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keys := &fakeKeys{keys: []Key{keyLeave}, inPlace: true}
			var o, e bytes.Buffer
			opened := 0
			code := Run(tt.args, Env{
				Stdout: &o, Stderr: &e, StdoutIsTerminal: tt.terminal,
				Caller:   func() caller.Caller { return caller.Caller{Kind: tt.kind} },
				OpenKeys: func() (Keys, error) { opened++; return keys, nil },
			})
			all := o.String() + e.String()
			switch tt.want {
			case "picker":
				if opened != 1 || code != 0 || !strings.Contains(all, pickIntro) {
					t.Errorf("want the picker: opened %d, exit %d, %q", opened, code, all)
				}
			case "status":
				if opened != 0 || !strings.Contains(all, "SERVICE_UNREACHABLE") {
					t.Errorf("want status: opened %d, exit %d, %q", opened, code, all)
				}
			case "help":
				if opened != 0 || code != 0 || !strings.Contains(all, "Start here") || strings.Contains(all, pickIntro) {
					t.Errorf("want the help: opened %d, exit %d, %q", opened, code, all)
				}
			}
		})
	}
}

// A terminal that cannot be taken gives the help, not an error.
func TestAPickerThatCannotOpenGivesTheHelp(t *testing.T) {
	var o, e bytes.Buffer
	code := Run(nil, Env{
		Stdout: &o, Stderr: &e, StdoutIsTerminal: true,
		Caller:   func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		OpenKeys: func() (Keys, error) { return nil, errors.New("no terminal") },
	})
	if code != 0 || !strings.Contains(o.String(), "Start here") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, o.String(), e.String())
	}
}

// Each choice prints its whole command, then runs that command: what the
// command itself prints follows the line. The terminal is given back before.
func TestEachChoicePrintsItsCommandThenRunsIt(t *testing.T) {
	// What each command prints here, with no zoyyad and no service manager
	// wired, so the test can tell that the right one ran.
	ran := map[string]string{
		// Before the install, the first choice says how to install.
		"zoyya status":                          "SERVICE_UNREACHABLE: zoyyad does not answer: it is not wired to this command line\nhint: install the service with `sudo zoyya service install`",
		"zoyya service install":                 "PLATFORM_UNSUPPORTED",
		"zoyya connection list --follow":        "SERVICE_UNREACHABLE",
		"zoyya connection list --group program": "SERVICE_UNREACHABLE",
		"zoyya doctor":                          "zoyyad does not answer",
		"zoyya --help":                          "Start here:",
	}
	if len(ran) != len(pickChoices) {
		t.Fatalf("the test knows %d choices, the picker has %d", len(ran), len(pickChoices))
	}
	for i, c := range pickChoices {
		t.Run(c.command(), func(t *testing.T) {
			keys := &fakeKeys{keys: []Key{digit(i + 1), keyEnter}, inPlace: true}
			p := pickWith(t, keys, 80)
			all := p.stdout + p.stderr
			line := "Running: " + c.command() + "\n"
			at := strings.Index(p.stdout, line)
			if at < 0 {
				t.Fatalf("no %q in %q", line, p.stdout)
			}
			want, ok := ran[c.command()]
			if !ok {
				t.Fatalf("the test does not know %q", c.command())
			}
			if !strings.Contains(all[at:], want) {
				t.Errorf("after %q, no %q: stdout %q, stderr %q", line, want, p.stdout, p.stderr)
			}
			if p.closedAtStart != 1 || p.closed != 1 {
				t.Errorf("the terminal was given back %d times before the run and %d in all, want 1 and 1", p.closedAtStart, p.closed)
			}
		})
	}
}

// Enter at once runs the first choice, which only looks.
func TestEnterAtOnceRunsTheFirstChoiceWhichIsReadTier(t *testing.T) {
	p := pickWith(t, &fakeKeys{keys: []Key{keyEnter}, inPlace: true}, 80)
	if !strings.Contains(p.stdout, "Running: zoyya status\n") {
		t.Errorf("stdout %q", p.stdout)
	}
	s := root.scan(pickChoices[0].args)
	if s.leaf == nil {
		t.Fatal("the first choice is no command")
	}
	if got, _ := tier.TierOf(s.leaf.Key); got != tier.TierRead {
		t.Errorf("the first choice is %s tier, want read", got)
	}
}

// The arrows move the choice and go round at both ends; a number picks a
// line without running it; Enter runs the line the choice is on. The line of
// the choice is redrawn with a carriage return alone.
func TestArrowsAndNumbersMoveTheChoice(t *testing.T) {
	last := len(pickChoices)
	for _, tt := range []struct {
		name string
		keys []Key
		want int // the choice that runs, from 1
	}{
		{"up from the first goes to the last", []Key{keyUp, keyEnter}, last},
		{"down from the last goes to the first", []Key{keyUp, keyDown, keyEnter}, 1},
		{"down twice", []Key{keyDown, keyDown, keyEnter}, 3},
		{"a number, then up", []Key{digit(5), keyUp, keyEnter}, 4},
		{"a number out of range does nothing", []Key{digit(3), digit(9), keyEnter}, 3},
		{"other keys do nothing", []Key{keyDown, keyOther, keyOther, keyEnter}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pickWith(t, &fakeKeys{keys: tt.keys, inPlace: true}, 80)
			want := pickChoices[tt.want-1]
			if !strings.Contains(p.stdout, "Running: "+want.command()+"\n") {
				t.Errorf("want %q to run: %q", want.command(), p.stdout)
			}
			if strings.Count(p.stdout, "Running:") != 1 {
				t.Errorf("more than one run: %q", p.stdout)
			}
			if !strings.Contains(p.stdout, "\r"+choiceLine(tt.want-1, 79)) {
				t.Errorf("the choice line of %d is not redrawn: %q", tt.want, p.stdout)
			}
		})
	}
}

// Escape, q, Ctrl-C and Ctrl-D (KeyLeave), a signal (the context ends) and a
// closed terminal all leave without running anything, and give the terminal
// back.
func TestLeavingRunsNothing(t *testing.T) {
	for _, tt := range []struct {
		name     string
		keys     *fakeKeys
		wantExit int
	}{
		{"a leave key at once", &fakeKeys{keys: []Key{keyLeave}, inPlace: true}, out.ExitOK},
		{"a leave key after moving", &fakeKeys{keys: []Key{keyDown, digit(2), keyLeave}, inPlace: true}, out.ExitOK},
		{"a signal", &fakeKeys{end: context.Canceled, inPlace: true}, out.ExitOK},
		{"a closed terminal", &fakeKeys{end: errors.New("the terminal closed"), inPlace: true}, out.ExitError},
		{"a leave line in line mode", &fakeKeys{keys: []Key{keyLeave}}, out.ExitOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pickWith(t, tt.keys, 80)
			if p.code != tt.wantExit || strings.Contains(p.stdout, "Running:") || !strings.Contains(p.stdout, pickNothing) {
				t.Errorf("exit %d (want %d), stdout %q, stderr %q", p.code, tt.wantExit, p.stdout, p.stderr)
			}
			if p.closed != 1 {
				t.Errorf("the terminal was given back %d times, want 1", p.closed)
			}
			if tt.wantExit != out.ExitOK && !strings.Contains(p.stderr, "CANCELLED") {
				t.Errorf("stderr %q", p.stderr)
			}
		})
	}
}

// A signal while the menu waits ends the picker through the context that
// Env.Interrupt gives.
func TestASignalAtTheMenuEndsThePicker(t *testing.T) {
	keys := &blockingKeys{}
	var o, e bytes.Buffer
	code := Run(nil, Env{
		Stdout: &o, Stderr: &e, StdoutIsTerminal: true,
		Caller:   func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		OpenKeys: func() (Keys, error) { return keys, nil },
		Interrupt: func(ctx context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(ctx)
			cancel() // the signal came
			return ctx, cancel
		},
	})
	if code != 0 || strings.Contains(o.String(), "Running:") || !keys.closed {
		t.Errorf("exit %d, closed %v, stdout %q", code, keys.closed, o.String())
	}
}

// blockingKeys sends no key: Next waits for the context.
type blockingKeys struct{ closed bool }

func (b *blockingKeys) Next(ctx context.Context) (Key, error) { <-ctx.Done(); return Key{}, ctx.Err() }
func (b *blockingKeys) InPlace() bool                         { return true }
func (b *blockingKeys) Close() error                          { b.closed = true; return nil }

// In line mode a number and Enter run a line; a line that names no line of
// the menu asks again.
func TestLineModeAsksAgainForALineWithoutAChoice(t *testing.T) {
	keys := &fakeKeys{keys: []Key{keyOther, keyEnter, digit(9), keyEnter, digit(5), keyEnter}}
	p := pickWith(t, keys, 80)
	if strings.Count(p.stdout, "Type a number from 1 to 6.") != 2 {
		t.Errorf("want two asks again: %q", p.stdout)
	}
	if !strings.Contains(p.stdout, "Running: zoyya doctor\n") || strings.Count(p.stdout, "Running:") != 1 {
		t.Errorf("stdout %q", p.stdout)
	}
	if strings.Contains(p.stdout, "\r") || !strings.Contains(p.stdout, pickHowLine) {
		t.Errorf("line mode redraws nothing and says how to type: %q", p.stdout)
	}
}

// A tiny terminal and a terminal of unknown width get lines that fit, and
// every byte the picker writes is ASCII, so a terminal in any locale shows it.
func TestThePickerFitsATinyTerminalInASCII(t *testing.T) {
	for _, width := range []int{40, 20, 0, -5, 200} {
		keys := &fakeKeys{keys: []Key{keyDown, keyDown, keyDown, keyUp, keyLeave}, inPlace: true}
		p := pickWith(t, keys, width)
		limit := width
		switch {
		case width <= 0:
			limit = defaultWidth
		case width < minWidth:
			limit = minWidth
		}
		for _, line := range strings.FieldsFunc(p.stdout, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if len(line) > limit-1 {
				t.Errorf("width %d: a line of %d columns: %q", width, len(line), line)
			}
		}
		for i := 0; i < len(p.stdout); i++ {
			if c := p.stdout[i]; c >= 0x80 || (c < 0x20 && c != '\n' && c != '\r') {
				t.Fatalf("width %d: byte %#x at %d is not plain ASCII text", width, c, i)
			}
		}
		if limit >= 40 && !strings.Contains(p.stdout, "zoyya connection list --follow") {
			t.Errorf("width %d: a command is missing: %q", width, p.stdout)
		}
	}
}

// At 40 columns the line of the current choice keeps each label whole: the
// admin mark, shown in full in the menu above, is left out there instead.
func TestTheChoiceLineKeepsTheLabelAt40Columns(t *testing.T) {
	for i, c := range pickChoices {
		line := choiceLine(i, 39)
		if len(line) > 39 || strings.HasSuffix(line, "...") || !strings.Contains(line, c.label) {
			t.Errorf("choice %d at 40 columns: %q", i+1, line)
		}
	}
	if got := choiceLine(1, 79); !strings.HasSuffix(got, "(needs admin rights)") {
		t.Errorf("at 80 columns the mark stays: %q", got)
	}
}

// A write that fails while the menu is drawn ends the picker; nothing runs.
func TestAFailedWriteEndsThePicker(t *testing.T) {
	keys := &fakeKeys{keys: []Key{keyEnter}, inPlace: true}
	var e bytes.Buffer
	code := Run(nil, Env{
		Stdout: failWriter{}, Stderr: &e, StdoutIsTerminal: true,
		Caller:   func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		OpenKeys: func() (Keys, error) { return keys, nil },
	})
	if code != out.ExitError || !strings.Contains(e.String(), "CANCELLED: using the terminal") || keys.closed != 1 {
		t.Errorf("exit %d, closed %d, stderr %q", code, keys.closed, e.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("the terminal is gone") }

// Each choice is a command that is built and runs as typed; the menu marks
// the one that needs admin rights from the tier table; and every command of
// "Start here" is a choice.
func TestPickChoicesAreBuiltCommands(t *testing.T) {
	var commands []string
	for _, c := range pickChoices {
		commands = append(commands, c.command())
		if len(c.label) > 34 {
			t.Errorf("%q: a label over 34 characters does not fit the choice line of a 40-column terminal", c.label)
		}
		if c.args[0] == "--help" {
			continue
		}
		if len(c.args) > 1 && c.args[0] == "config" && c.args[1] == "set" {
			t.Errorf("%q offers a setting: the modes that hold back or ask are not built", c.command())
		}
		s := root.scan(c.args)
		if s.err != nil || s.leaf == nil {
			t.Errorf("%q does not parse: %v", c.command(), s.err)
			continue
		}
		k := s.leaf.Key
		if _, ok := handlers[k]; !ok {
			t.Errorf("%q is not built", c.command())
		}
		tr, _ := tier.TierOf(k)
		if tr != tier.TierRead && !daemonChecks[k] && !systemChecks[k] {
			t.Errorf("%q is %s tier and nothing checks it", c.command(), tr)
		}
		if c.admin && !tier.AdminOf(k) {
			t.Errorf("%q is marked as needing admin rights, the tier table says it needs none", c.command())
		}
		if !c.admin && tier.AdminOf(k) {
			// Not marked although its command can need admin rights: this
			// run must answer without them.
			var o, e bytes.Buffer
			code := Run(c.args, Env{Stdout: &o, Stderr: &e, StdoutIsTerminal: true, Admin: func() bool { return false }})
			if code != 0 || strings.Contains(e.String(), "ADMIN_REQUIRED") {
				t.Errorf("%q is not marked as needing admin rights, and without them it answers: exit %d, %q", c.command(), code, e.String())
			}
		}
	}
	for _, s := range startHere {
		args, _ := startArgs(s)
		found := false
		for _, c := range commands {
			found = found || c == "zoyya "+strings.Join(args, " ")
		}
		if !found {
			t.Errorf("Start here names %q, which is no choice of the picker", s)
		}
	}
}

// "Start here" lists built commands only: a first-time person who runs one
// gets an answer, not NOT_BUILT.
func TestStartHereCommandsAreBuilt(t *testing.T) {
	for _, c := range startHere {
		args, _ := startArgs(c)
		s := root.scan(args)
		if s.leaf == nil {
			t.Errorf("%q is no command", c)
			continue
		}
		if _, ok := handlers[s.leaf.Key]; !ok {
			t.Errorf("Start here names %q, which is not built", c)
		}
	}
}

func TestWrapBreaksAtSpacesAndKeepsTheLead(t *testing.T) {
	for _, tt := range []struct {
		in, indent string
		limit      int
		want       string
	}{
		{"short", "", 10, "short"},
		{"one two three four", "", 9, "one two\nthree\nfour"},
		{"  1  a long label here", "     ", 12, "  1  a long\n     label\n     here"},
		{"averyveryverylongword next", "  ", 10, "averyveryverylongword\n  next"},
		{"averyveryverylongword", "  ", 10, "averyveryverylongword"},
	} {
		if got := wrap(tt.in, tt.limit, tt.indent); got != tt.want {
			t.Errorf("wrap(%q, %d) = %q, want %q", tt.in, tt.limit, got, tt.want)
		}
	}
}
