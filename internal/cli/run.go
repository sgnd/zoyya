package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/service"
	"github.com/sgnd/zoyya/internal/tier"
)

// Env is what Run needs from the process around it.
type Env struct {
	Stdout, Stderr io.Writer
	Version        string
	// StdoutIsTerminal: stdout is a terminal. It picks text or the JSON
	// envelope for the output (-o decides either way) and nothing else. It
	// does not say who is calling: an agent has a terminal too.
	StdoutIsTerminal bool
	// Caller says who runs the command; nil means nobody was detected. It is
	// a function because the look at the processes above costs a few reads.
	Caller func() caller.Caller
	// Daemon talks to zoyyad. nil: none can be reached.
	Daemon Daemon
	// Service runs zoyyad's service. nil: this system has none zoyya can
	// run yet (every system but Linux).
	Service *service.Manager
	// Admin reports whether the command runs with admin rights (root).
	// nil: it does not.
	Admin func() bool
	// Home is the home folder of the person who runs the command, for the
	// commands that write the person's own files. nil: it is not known.
	Home func() (string, error)
	// PersonAgent starts what lets zoyyad's person check ask this person for
	// an admin's password on this terminal (polkit's terminal agent), and
	// returns the function that stops it. nil: nothing is started.
	PersonAgent func() (stop func())
	// Interrupt returns a context that ends on Ctrl-C or a request to stop
	// (SIGTERM), so a command that follows new lines ends cleanly. nil: no
	// signal is caught, and Ctrl-C ends the process the system's way.
	Interrupt func(context.Context) (context.Context, context.CancelFunc)
	// OpenKeys takes the terminal for the picker, which zoyya alone opens
	// for a person. nil: there is no terminal to read keys from, and zoyya
	// alone shows the help.
	OpenKeys func() (Keys, error)
	// Width is the width of the terminal in columns; nil or 0: not known.
	Width func() int
	// Now is the clock that --since and --until count back from. nil:
	// time.Now.
	Now func() time.Time
}

// now is Env.Now, or time.Now.
func (e Env) now() time.Time {
	if e.Now == nil {
		return time.Now()
	}
	return e.Now()
}

// interrupt is Env.Interrupt, or a context that ends only by its cancel.
func (e Env) interrupt() (context.Context, context.CancelFunc) {
	if e.Interrupt == nil {
		return context.WithCancel(context.Background())
	}
	return e.Interrupt(context.Background())
}

// IsPerson reports whether a person runs the command. Only Caller says so;
// a terminal never does.
func (e Env) IsPerson() bool { return e.Caller != nil && e.Caller().IsPerson() }

// kind is the kind of the caller; Script when nobody was detected.
func (e Env) kind() caller.Kind {
	if e.Caller == nil {
		return caller.Script
	}
	return e.Caller().Kind
}

// isAgent reports whether an AI agent was detected as the caller.
func (e Env) isAgent() bool { return e.Caller != nil && e.Caller().IsAgent() }

// router is the command tree, the tier of each command and the code behind
// it. Run uses the table's; a test can build its own.
type router struct {
	tree     *node
	tierOf   func(tier.Key) (tier.Tier, bool)
	handlers map[tier.Key]handler
	// daemonChecks are the commands above read tier that zoyyad checks.
	daemonChecks map[tier.Key]bool
	// systemChecks are the commands above read tier whose one need, admin
	// rights, the system checks.
	systemChecks map[tier.Key]bool
	// ownFiles are the commands above read tier that change only zoyya's own
	// files in the caller's home, so they need no check.
	ownFiles map[tier.Key]bool
}

var tableRouter = router{tree: root, tierOf: tier.TierOf, handlers: handlers, daemonChecks: daemonChecks,
	systemChecks: systemChecks, ownFiles: ownFiles}

// Run routes args to a command, prints its result and returns the exit code.
func Run(args []string, env Env) int { return tableRouter.run(args, env) }

func (r router) run(args []string, env Env) int {
	start := time.Now()
	s := r.tree.scan(args)
	o := output{env: env, format: s.format, start: start}

	switch {
	case s.wordErr:
		// A word that is not in the table is an error, also with --help.
		return o.emit(commandOf(s), Result{}, s.err)
	case s.help:
		return o.emit(commandOf(s), s.helpResult(), nil)
	case s.err != nil && !s.incomplete:
		return o.emit(commandOf(s), Result{}, s.err)
	case s.leaf == nil && !s.bare:
		return o.emit(commandOf(s), Result{}, s.err)
	case s.leaf == nil:
		// zoyya alone (spec 2.5): a person at a terminal gets the picker; an
		// agent, a pipe or -o gets the state of zoyya. An agent has a
		// terminal too, so a detected agent gets the state. A script or a
		// caller zoyya could not place gets the help at a terminal: the
		// picker runs commands, so it opens for a person only.
		st := r.tree.kids["status"]
		if (env.StdoutIsTerminal && s.format == "" && !env.isAgent()) || st == nil || st.leaf == nil {
			if keys := r.openPicker(env, s.format); keys != nil {
				return r.pick(env, keys)
			}
			return o.emit("", s.helpResult(), nil)
		}
		s.leaf = st.leaf
	}
	leaf := *s.leaf
	t, ok := r.tierOf(leaf.Key)
	if !ok {
		return o.emit(leaf.Command(), Result{}, noTier(leaf))
	}
	h, ok := r.handlers[leaf.Key]
	if !ok {
		// A dry run changes nothing, so no tier stops it.
		if t == tier.TierPerson && s.in.flags["dry-run"] != "true" {
			if oe := personStop(leaf, env.kind()); oe != nil {
				return o.emit(leaf.Command(), Result{}, oe)
			}
		}
		h = notBuilt
	} else if t != tier.TierRead && !r.daemonChecks[leaf.Key] && !r.systemChecks[leaf.Key] && !r.ownFiles[leaf.Key] {
		// The command line checks no tier above read (a person's yes, a
		// caller that is not an agent). A command above read tier does not
		// run unless zoyyad checks it, the system checks its one need, or it
		// is listed as one that needs no check, so a handler added without
		// one of these cannot be reached.
		return o.emit(leaf.Command(), Result{}, notEnforced(leaf))
	}
	res, herr := h(call{leaf: leaf, in: s.in, version: env.Version, env: env, format: s.format, built: r.handlers})
	if herr != nil && herr.Code == string(out.AdminRequired) {
		herr.Hint = "run it again with sudo: " + sudoLine(args)
	}
	return o.emit(leaf.Command(), res, herr)
}

// sudoLine is the command line as typed, with sudo zoyya in front: the
// admin prefix hint. Each word is quoted for a shell, so pasting it runs
// the same command and nothing else.
func sudoLine(args []string) string {
	words := make([]string, 0, len(args)+2)
	words = append(words, "sudo", "zoyya")
	for _, a := range args {
		words = append(words, shellWord(plain(a)))
	}
	return strings.Join(words, " ")
}

// shellWord quotes s for a POSIX shell; a plain word stays as it is.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.,:/@%+=") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// commandOf is the table's words that were reached, also on an error, so the
// output names the command without repeating what was typed.
func commandOf(s scanned) string { return strings.Join(s.words, " ") }

// notEnforced stops a leaf above read tier that has a handler: the tier is
// not enforced yet, so the handler must not run.
func notEnforced(l Leaf) *out.Error {
	return out.Errf(out.TierMissing,
		"this is a bug in Zoyya: no check of the safety tier runs yet; report it, no flag lifts this stop",
		"%s is above read tier and has no tier check, so it does not run", l.Command())
}

// noTier stops a leaf that has no tier row: without one zoyya cannot tell
// what an agent may do with it, so it does not run.
func noTier(l Leaf) *out.Error {
	return out.Errf(out.TierMissing,
		"this is a bug in Zoyya: the command has no safety tier; report it, no flag lifts this stop",
		"%s has no safety tier, so it does not run", l.Command())
}

// output prints a result the way the caller asked.
type output struct {
	env    Env
	format string // from -o; empty when not given
	start  time.Time
}

func (o output) json() bool {
	switch o.format {
	case "json":
		return true
	case "text":
		return false
	}
	return !o.env.StdoutIsTerminal
}

func (o output) emit(command string, res Result, err *out.Error) int {
	env := o.env
	if o.json() {
		e := out.Envelope{
			OK: err == nil, Command: command, Data: res.Data, Error: err,
			Meta: out.Meta{Version: env.Version, DurationMS: time.Since(o.start).Milliseconds(),
				WouldNeed: res.WouldNeed, Warnings: res.Warnings},
		}
		if werr := out.Write(env.Stdout, e, false); werr != nil {
			fmt.Fprintf(env.Stderr, "zoyya: writing the result: %v\n", werr)
			return out.ExitError
		}
	} else if err != nil {
		// A result that came with the error (the checks of doctor) is still
		// the answer, and the error says what else is wrong.
		fmt.Fprint(env.Stdout, res.Text)
		hint := err.Hint
		if hint == "" {
			hint = out.DefaultHint(err.Exit)
		}
		fmt.Fprintf(env.Stderr, "zoyya: %s: %s\nhint: %s\n", err.Code, err.Message, hint)
	} else {
		fmt.Fprint(env.Stdout, res.Text)
	}
	if !o.json() {
		for _, w := range res.Warnings {
			fmt.Fprintf(env.Stderr, "warning: %s\n", plain(w))
		}
	}
	if err != nil {
		return err.Exit
	}
	return out.ExitOK
}
