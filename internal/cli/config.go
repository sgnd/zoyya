package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

const keysHint = "run `zoyya config show` to see every setting"

// valueText is a value as one line: text, or the names of a list separated
// by commas.
func valueText(v any) string {
	switch x := v.(type) {
	case string:
		return plain(x)
	case []any:
		names := make([]string, 0, len(x))
		for _, e := range x {
			names = append(names, plain(fmt.Sprint(e)))
		}
		if len(names) == 0 {
			return "(none)"
		}
		return strings.Join(names, ",")
	case nil:
		return ""
	}
	return plain(fmt.Sprint(v))
}

// runConfigShow lists every setting with its value and where the value
// comes from.
func runConfigShow(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	a := c.ask("config show", nil, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d config.ShowData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: showText(d)}, nil
}

func showText(d config.ShowData) string {
	kw, vw := 0, 0
	for _, s := range d.Settings {
		kw, vw = max(kw, len(s.Key)), max(vw, len(valueText(s.Value)))
	}
	var b strings.Builder
	for _, s := range d.Settings {
		source := "default"
		switch {
		case s.Locked:
			source = "set by the managed policy"
		case s.Set:
			source = "set"
		}
		if s.NotInForce {
			source += "; " + config.NotInForceText
		}
		fmt.Fprintf(&b, "%-*s  %-*s  %s\n", kw, plain(s.Key), vw, valueText(s.Value), source)
	}
	for _, f := range d.Files {
		for _, h := range f.Held {
			fmt.Fprintf(&b, "held in %s: %s\n", plain(f.Name), plain(h))
		}
		if f.Import != "" {
			fmt.Fprintf(&b, "to apply the held parts, run: %s\n", plain(f.Import))
		}
		for _, p := range f.Problems {
			fmt.Fprintf(&b, "problem in %s: %s\n", plain(f.Name), plain(p))
		}
	}
	return b.String()
}

// runConfigGet prints the value of one setting.
func runConfigGet(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "one setting")
	if oe != nil {
		return Result{}, oe
	}
	a := c.ask("config get", map[string]string{"key": names[0]}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ConfigGetData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	text := valueText(d.Value) + "\n"
	if d.NotInForce {
		text = valueText(d.Value) + " (" + config.NotInForceText + ")\n"
	}
	return Result{Data: a.resp.Data, Text: text}, nil
}

// runConfigSet changes one setting. With no value it prints the values the
// setting takes, one plain line each, and asks nothing of zoyyad.
func runConfigSet(c call) (Result, *out.Error) {
	names, oe := c.names(1, 2, "a setting and a value")
	if oe != nil {
		return Result{}, oe
	}
	key := names[0]
	if len(names) == 1 {
		return choices(key)
	}
	dry := c.in.flags["dry-run"] == "true"
	a := c.ask("config set", map[string]string{"key": key, "value": names[1]}, dry, changeTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ConfigSetData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed, Warnings: a.resp.Meta.Warnings, Text: setText(d, a.resp.Meta.WouldNeed)}, nil
}

func setText(d api.ConfigSetData, need []string) string {
	key, old, now := plain(d.Key), valueText(d.OldValue), valueText(d.Value)
	switch {
	case d.DryRun && !d.Changed:
		return fmt.Sprintf("%s is %s already: nothing would change\n", key, now)
	case d.DryRun:
		needs := "nothing more"
		if len(need) > 0 {
			needs = plainJoin(need)
		}
		return fmt.Sprintf("would set %s from %s to %s\nwould need: %s\n", key, old, now, needs) + strictText(d.Strict)
	case !d.Changed:
		return fmt.Sprintf("%s is %s already: nothing was changed\n", key, now)
	}
	text := fmt.Sprintf("%s: %s -> %s\n", key, old, now)
	if d.Waits != nil {
		text += waitText(*d.Waits) + "\n"
	}
	return text + strictText(d.Strict)
}

// strictText says what a strict mode cuts and what stays, how the session
// reaches this machine, and the warnings, one line each. "" for nil.
func strictText(s *api.StrictData) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "cuts: %s\n", plainJoin(s.Cuts))
	fmt.Fprintf(&b, "stays: %s\n", plainJoin(s.Stays))
	fmt.Fprintf(&b, "your session: %s\n", sessionText(s.Session))
	for _, w := range s.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", plain(w))
	}
	return b.String()
}

// sessionText is how the session reaches this machine, in one line.
func sessionText(d api.SessionData) string {
	switch d.Way {
	case "local":
		return "on this machine, not over the network"
	case "network":
		return fmt.Sprintf("over SSH from %s on %s, which a strict mode does not cut", plain(d.From), plain(d.Interface))
	case "tunnel":
		text := fmt.Sprintf("over SSH from %s through the %s tunnel", plain(d.From), plain(d.Tunnel))
		if d.Interface != "" {
			text += " " + plain(d.Interface)
		}
		if d.Program != "" {
			text += " of " + plain(d.Program)
		}
		if d.Kept {
			text += ", which an allow rule keeps"
		}
		return text
	}
	if d.Why != "" {
		return "not known: " + plain(d.Why)
	}
	return "not known"
}

// waitText says that block-all goes back by itself, and how to keep it.
func waitText(w api.ModeWait) string {
	return fmt.Sprintf("block-all goes back to %s at %s (60 seconds) unless you confirm it: sudo zoyya config set mode block-all",
		plain(w.To), w.At.Local().Format(time.TimeOnly))
}

func plainJoin(items []string) string {
	clean := make([]string, len(items))
	for i, s := range items {
		clean[i] = plain(s)
	}
	return strings.Join(clean, ", ")
}

// choices is `config set KEY` with no value: what the setting is for and the
// values it takes.
func choices(key string) (Result, *out.Error) {
	h, ok := config.Help(key)
	if !ok {
		return Result{}, out.Usage("%.64q is not a setting", key).WithHint(keysHint)
	}
	w := 0
	for _, ch := range h.Choices {
		w = max(w, len(ch.Value))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", h.Key, h.About)
	for _, ch := range h.Choices {
		fmt.Fprintf(&b, "  %-*s  %s\n", w, ch.Value, ch.Meaning)
	}
	def := h.Default
	if def == "" {
		def = "(none)"
	}
	fmt.Fprintf(&b, "after install: %s\n", def)
	return Result{Data: h, Text: b.String()}, nil
}
