package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/tier"
)

// ruleFields are the flags of a command that are fields of a rule, with
// their text, as zoyyad takes them.
func (c call) ruleFields() map[string]string {
	fields := map[string]string{}
	for _, name := range append(tier.RuleFields(), "off") {
		if v, ok := c.in.flags[name]; ok {
			fields[name] = v
		}
	}
	return fields
}

// runRuleCreate creates a rule from its flags.
func runRuleCreate(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name: the rule is in its flags"); oe != nil {
		return Result{}, oe
	}
	if _, ok := c.in.flags["connection"]; ok {
		return Result{}, out.Errf(out.NotBuilt, "give the fields as flags; `zoyya schema` lists them",
			"--connection: Coming soon")
	}
	return c.ruleWrite("rule create", api.RuleChangeArgs{Fields: c.ruleFields()})
}

// runRuleEdit changes the fields of one rule, or switches it off or on.
func runRuleEdit(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "one rule: its number or its id")
	if oe != nil {
		return Result{}, oe
	}
	return c.ruleWrite("rule edit", api.RuleChangeArgs{Name: names[0], Fields: c.ruleFields()})
}

// runRuleRemove removes one rule or more.
func runRuleRemove(c call) (Result, *out.Error) {
	names, oe := c.names(1, rules.MaxRules, "one rule or more: their numbers or ids")
	if oe != nil {
		return Result{}, oe
	}
	return c.ruleWrite("rule remove", api.RuleRemoveArgs{Names: names})
}

func (c call) ruleWrite(command string, args any) (Result, *out.Error) {
	dry := c.in.flags["dry-run"] == "true"
	a := c.ask(command, args, dry, changeTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.RuleWriteData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed, Warnings: a.resp.Meta.Warnings,
		Text: writeText(command, d, a.resp.Meta.WouldNeed)}, nil
}

func writeText(command string, d api.RuleWriteData, need []string) string {
	var b strings.Builder
	verb := map[string]string{"rule create": "created", "rule edit": "changed", "rule remove": "removed", "import": "imported"}[command]
	switch {
	case !d.Changed && d.DryRun:
		b.WriteString("nothing would change\n")
		return b.String()
	case !d.Changed:
		b.WriteString("nothing was changed: the rule is like that already\n")
		return b.String()
	case d.DryRun:
		verb = "would be " + verb
	}
	for _, r := range d.Rules {
		fmt.Fprintf(&b, "rule %d %s: %s\n", r.Number, verb, ruleLine(r))
	}
	if d.DryRun {
		needs := "nothing more"
		if len(need) > 0 {
			needs = plainJoin(need)
		}
		fmt.Fprintf(&b, "would need: %s\n", needs)
		return b.String()
	}
	for _, u := range d.Undo {
		fmt.Fprintf(&b, "to undo it: %s\n", plain(u))
	}
	return b.String()
}

// ruleLine is a rule as one line: its fields as the flags of rule create.
func ruleLine(r api.RuleData) string {
	parts := make([]string, 0, len(r.Fields))
	for _, f := range r.Fields {
		v := plain(f.Value)
		if v == "" || strings.ContainsAny(v, " '\"") {
			v = strconv.Quote(v)
		}
		parts = append(parts, "--"+plain(f.Name)+" "+v)
	}
	return strings.Join(parts, " ")
}

// ruleKind reads --kind, a list of kinds of rules: "user" when it names
// them, or "" when it names none. The other kinds are not built.
func (c call) ruleKind(hint string) (string, *out.Error) {
	kind := ""
	for _, k := range strings.Split(c.in.flags["kind"], ",") {
		switch k {
		case "":
		case "user":
			kind = k
		case "default", "platform", "third-party", "recent":
			return "", out.Errf(out.NotBuilt, hint, "--kind %s: Coming soon", k)
		default:
			return "", out.Usage("--kind of %s takes user", c.leaf.Command()).WithHint(hint)
		}
	}
	return kind, nil
}

// runRuleList lists the rules in the order in which they win.
func runRuleList(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	if c.in.flags["usage"] == "true" {
		return Result{}, out.Errf(out.NotBuilt, "run `zoyya rule list` without --usage", "--usage: Coming soon")
	}
	kind, oe := c.ruleKind("run `zoyya rule list --kind user`")
	if oe != nil {
		return Result{}, oe
	}
	a := c.ask("rule list", api.RuleListArgs{Kind: kind, Find: c.in.flags["find"]}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.RuleListData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: listText(d, kind != "" || c.in.flags["find"] != "")}, nil
}

func listText(d api.RuleListData, filtered bool) string {
	var b strings.Builder
	switch {
	case len(d.Rules) == 0 && filtered:
		b.WriteString("No rule matches.\n")
	case len(d.Rules) == 0:
		b.WriteString("No rules yet: zoyya rule create\n")
	}
	for _, r := range d.Rules {
		b.WriteString(ruleRow(r))
	}
	if d.Mode != "" {
		fmt.Fprintf(&b, "a connection no rule decides: mode %s\n", plain(d.Mode))
	}
	return b.String()
}

// ruleRow is one rule in a list: its name, its state when it is not on, and
// its fields.
func ruleRow(r api.RuleData) string {
	name := strconv.Itoa(r.Number)
	if r.Origin != "local" {
		name = plain(r.Origin) + " " + name
	}
	if r.ID != "" {
		name += " (" + plain(r.ID) + ")"
	}
	if r.State != "on" {
		name += " [" + plain(r.State) + "]"
	}
	return fmt.Sprintf("%-6s  %s\n", name, ruleLine(r))
}

// runRuleShow shows one rule and why it is on or off.
func runRuleShow(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "one rule: its number or its id")
	if oe != nil {
		return Result{}, oe
	}
	a := c.ask("rule show", api.RuleNameArgs{Name: names[0]}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.RuleShowData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	w := kv{width: 9}
	fmt.Fprintf(&w.b, "Rule %d\n", d.Rule.Number)
	if d.Rule.Origin != "local" {
		w.line("from", plain(d.Rule.Origin))
	}
	if d.Rule.ID != "" {
		w.line("id", plain(d.Rule.ID))
	}
	for _, f := range d.Rule.Fields {
		w.line(plain(f.Name), plain(f.Value))
	}
	w.line("state", plain(d.Rule.State)+": "+plain(d.Why))
	for _, n := range d.Notes {
		w.line("note", plain(n.Text))
	}
	return Result{Data: a.resp.Data, Text: w.b.String()}, nil
}

// runRuleCheck says what can be tidied in the rules in force, or in a file
// of rules, which it reads itself and checks without zoyyad.
func runRuleCheck(c call) (Result, *out.Error) {
	names, oe := c.names(0, 1, "a file of rules, or nothing for the rules in force")
	if oe != nil {
		return Result{}, oe
	}
	if len(names) == 1 {
		d, oe := checkFile(names[0], c.env.now)
		if oe != nil {
			return Result{}, oe
		}
		return Result{Data: d, Text: ruleCheckText(d)}, nil
	}
	a := c.ask("rule check", nil, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.RuleCheckData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: ruleCheckText(d)}, nil
}

// checkFile reads a rules file, at most the size a rules file may have, and
// checks it as zoyyad checks the rules in force.
func checkFile(path string, now func() time.Time) (api.RuleCheckData, *out.Error) {
	f, err := os.Open(path)
	if err != nil {
		return api.RuleCheckData{}, out.Errf(out.CodeUsage, "name a rules file you can read", "cannot read %.256q", path)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, rules.MaxFileBytes+1))
	if err != nil {
		return api.RuleCheckData{}, out.Errf(out.CodeUsage, "name a rules file you can read", "cannot read %.256q", path)
	}
	set, err := rules.Parse(data)
	if err != nil {
		msg := err.Error()
		if !errors.Is(err, rules.ErrInvalid) {
			msg = "the file is not a rules file"
		}
		return api.RuleCheckData{}, out.Errf(out.RuleInvalid, "fix the faults, then check it again", "%s", plain(strings.ReplaceAll(msg, "\n", "; ")))
	}
	d := api.RuleCheckData{Rules: len(set.Rules), Notes: []api.RuleNote{}}
	for _, n := range rules.Check(set, now(), runtime.GOOS) {
		d.Notes = append(d.Notes, api.RuleNote{Origin: "file", Note: n})
	}
	return d, nil
}

func ruleCheckText(d api.RuleCheckData) string {
	var b strings.Builder
	if len(d.Notes) == 0 {
		fmt.Fprintf(&b, "%d rule(s) checked: nothing to tidy\n", d.Rules)
		return b.String()
	}
	for _, n := range d.Notes {
		name := "rule " + strconv.Itoa(n.Number)
		if n.Origin == "managed" {
			name = "managed " + name
		}
		fmt.Fprintf(&b, "%s: %s\n", name, plain(n.Text))
		if n.Kind == rules.NoteEnded && n.Origin == "local" {
			fmt.Fprintf(&b, "  remove it with: sudo zoyya rule remove %d\n", n.Number)
		}
	}
	fmt.Fprintf(&b, "%d rule(s) checked, %d note(s)\n", d.Rules, len(d.Notes))
	return b.String()
}
