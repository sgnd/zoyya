package cli

import (
	"fmt"
	"strings"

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
	if oe := c.parseRest().check(c, 0, 0, "no name"); oe != nil {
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
	p := c.parseRest()
	if oe := p.check(c, 1, 1, "one setting"); oe != nil {
		return Result{}, oe
	}
	a := c.ask("config get", map[string]string{"key": p.names[0]}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ConfigGetData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: valueText(d.Value) + "\n"}, nil
}

// runConfigSet changes one setting. With no value it prints the values the
// setting takes, one plain line each, and asks nothing of zoyyad.
func runConfigSet(c call) (Result, *out.Error) {
	p := c.parseRest()
	if oe := p.check(c, 1, 2, "a setting and a value"); oe != nil {
		return Result{}, oe
	}
	key := p.names[0]
	if len(p.names) == 1 {
		return choices(key)
	}
	dry := p.flags["dry-run"] == "true"
	a := c.ask("config set", map[string]string{"key": key, "value": p.names[1]}, dry, changeTimeout)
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
		return fmt.Sprintf("would set %s from %s to %s\nwould need: %s\n", key, old, now, needs)
	case !d.Changed:
		return fmt.Sprintf("%s is %s already: nothing was changed\n", key, now)
	}
	return fmt.Sprintf("%s: %s -> %s\n", key, old, now)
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
