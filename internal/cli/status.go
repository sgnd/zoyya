package cli

import (
	"fmt"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// kv writes lines of "label  value" with the labels in one column.
type kv struct {
	b     strings.Builder
	width int
}

func (w *kv) line(label, value string) {
	fmt.Fprintf(&w.b, "%-*s  %s\n", w.width, label, value)
}

func (w *kv) more(value string) { w.line("", value) }

// runStatus says the state now: the mode and what happens when the daemon
// stops, the profile, the rules in force, the state of each config file with
// the command that applies held parts, the last row of the audit and the
// version of the daemon.
func runStatus(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	a := c.ask("status", nil, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.StatusData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: statusText(c.version, d)}, nil
}

// modeLaterText marks a mode the files set but that is not in force as
// Coming soon. A mode this command line does not know gets its words only.
func modeLaterText(mode string) string {
	if config.ModeRelease(rules.Mode(mode)) != "" {
		return " (Coming soon; until then every connection passes)"
	}
	return ", not in force"
}

func statusText(cliVersion string, d api.StatusData) string {
	w := kv{width: 7}
	w.line("zoyya", fmt.Sprintf("%s, zoyyad %s (socket API %d)", plain(cliVersion), plain(d.Version), d.API))
	w.line("service", plain(d.Service))
	if d.Mode != "" {
		w.line("mode", plain(d.Mode)+" ("+failActionText(d.FailAction)+")")
		if d.Waits != nil {
			w.more("  " + waitText(*d.Waits))
		}
		if d.ModeSet != "" {
			w.more("  set: " + plain(d.ModeSet) + modeLaterText(d.ModeSet))
		}
		w.line("profile", plain(d.Profile))
		if len(d.NotInForce) > 0 {
			w.more("  settings " + plainJoin(d.NotInForce) + ": " + config.NotInForceText)
		}
		w.line("rules", fmt.Sprintf("%d in force, generation %d", d.RuleCount, d.Generation))
	}
	for i, f := range d.Files {
		label := ""
		if i == 0 {
			label = "files"
		}
		w.line(label, plain(f.Name)+": from "+plain(f.From))
		for _, h := range f.Held {
			w.more("  held: " + plain(h))
		}
		if f.Import != "" {
			w.more("  to apply the held parts, run: " + plain(f.Import))
		}
		for _, pr := range f.Problems {
			w.more("  problem: " + plain(pr))
		}
	}
	if d.Log != nil {
		w.line("log", logText(*d.Log))
	}
	if d.Person != nil {
		w.line("person", personText(*d.Person))
		w.more("  stops: " + plain(d.Person.Stops))
		w.more("  cannot stop: " + plain(d.Person.CannotStop))
		if d.Person.Problem != "" {
			w.more("  why: " + plain(d.Person.Problem))
		}
	}
	if d.Names != nil {
		w.line("names", plain(d.Names.Message))
	}
	w.line("caller", plain(d.Caller.Account)+", "+plain(d.Caller.Kind))
	return w.b.String()
}

// personText names the person check of the machine.
func personText(p api.PersonData) string {
	switch p.Kind {
	case "polkit":
		return "person check: polkit (an admin's password each time)"
	case "terminal":
		return "person check: terminal only (a typed code, not a password)"
	case "none":
		return "person check: none (no person-tier change can be confirmed)"
	}
	return "person check: " + plain(p.Kind)
}

func failActionText(a string) string {
	switch a {
	case "open":
		return "if zoyyad stops, connections that no cached rule denies pass"
	case "closed":
		return "if zoyyad stops, only DNS and localhost pass, as allow-dns and allow-localhost say"
	}
	return "what happens when zoyyad stops is not known"
}

func logText(l api.LogData) string {
	s := plain(l.State)
	if l.Problem != "" {
		s += ": " + plain(l.Problem)
	}
	if l.LastRow != nil {
		s += fmt.Sprintf(", last row %d (%s) at %s", l.LastRow.Seq, plain(l.LastRow.Outcome), plain(l.LastRow.At))
	} else if l.State == "open" {
		s += ", no rows yet"
	}
	return s
}
