package cli

import (
	"fmt"
	"strings"

	"github.com/sgnd/zoyya/internal/tier"
)

// There is no help command and there are no help topics: --help at each
// level is the help.

type helpCommand struct {
	Name  string `json:"name"`
	Short string `json:"short"`
}

type helpGroup struct {
	Title    string        `json:"title"`
	Commands []helpCommand `json:"commands"`
}

// helpData is what help says, for an agent's envelope.
type helpData struct {
	Usage     string        `json:"usage"`
	Short     string        `json:"short"`
	Long      string        `json:"long,omitempty"`
	StartHere []string      `json:"start_here,omitempty"`
	Groups    []helpGroup   `json:"groups,omitempty"`
	Commands  []helpCommand `json:"commands,omitempty"`
	Tier      string        `json:"tier,omitempty"`
	Safety    string        `json:"safety,omitempty"`
	Flags     []string      `json:"flags,omitempty"`
	Examples  []string      `json:"examples,omitempty"`
}

// usageLine is the usage of a command: its words, then the flags. A command
// that takes a program command after "--" has its flags first.
func usageLine(l Leaf) string {
	if strings.HasPrefix(l.Args, "--") {
		return "zoyya " + l.Command() + " [flags] " + l.Args
	}
	return strings.Join(strings.Fields("zoyya "+l.Command()+" "+l.Args+" [flags]"), " ")
}

// shortOf is the Short of a child of a node: a leaf's own, or its group's.
func shortOf(n *node, words []string) string {
	if n.leaf != nil {
		return n.leaf.Short
	}
	return groupShort[strings.Join(words, " ")]
}

func (n *node) helpCommands(words []string) []helpCommand {
	var cs []helpCommand
	for _, name := range n.order {
		cs = append(cs, helpCommand{name, shortOf(n.kids[name], append(append([]string{}, words...), name))})
	}
	return cs
}

// help says what comes next at the level the words reach.
func (s scanned) helpResult() Result {
	words := s.words
	if s.leaf != nil {
		return leafHelp(*s.leaf)
	}
	if len(words) == 0 {
		return rootHelp(s.at)
	}
	path := strings.Join(words, " ")
	d := helpData{Usage: "zoyya " + path + " <command>", Short: groupShort[path], Commands: s.at.helpCommands(words)}
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n\n%s\n\ncommands:\n", d.Usage, d.Short)
	writeCommands(&b, d.Commands)
	return Result{Data: d, Text: b.String()}
}

func writeCommands(b *strings.Builder, cs []helpCommand) {
	for _, c := range cs {
		fmt.Fprintf(b, "  %-12s %s\n", c.Name, c.Short)
	}
}

func rootHelp(at *node) Result {
	d := helpData{Usage: "zoyya <command> [flags]", Short: groupShort[""], StartHere: startHere}
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n\n%s\n\nStart here:\n", d.Usage, d.Short)
	for _, c := range startHere {
		fmt.Fprintf(&b, "  %s\n", c)
	}
	for _, g := range topGroups {
		hg := helpGroup{Title: g.title}
		fmt.Fprintf(&b, "\n%s:\n", g.title)
		for _, name := range g.names {
			c, ok := at.kids[name]
			if !ok {
				continue
			}
			hg.Commands = append(hg.Commands, helpCommand{name, shortOf(c, []string{name})})
		}
		writeCommands(&b, hg.Commands)
		d.Groups = append(d.Groups, hg)
	}
	b.WriteString("\nRun `zoyya COMMAND --help` for the next words of a command.\n")
	return Result{Data: d, Text: b.String()}
}

// comingSoon ends the long help of a command that has no code behind it yet.
const comingSoon = "Coming soon: this command does not run yet."

// longOf is the long help of a command as help and the schema show it: it
// says so when the command is not in built, the commands with code behind
// them.
func longOf(l Leaf, built map[tier.Key]handler) string {
	if _, ok := built[l.Key]; !ok {
		return l.Long + " " + comingSoon
	}
	return l.Long
}

func leafHelp(l Leaf) Result {
	t, _ := tier.TierOf(l.Key)
	d := helpData{
		Usage: usageLine(l), Short: l.Short, Long: longOf(l, handlers), Tier: t.String(), Safety: safetyLine(l.Key),
		Flags: l.Flags, Examples: l.Examples,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n\n%s\n\n%s\n\n%s\n\nFlags:\n", d.Usage, d.Short, d.Long, d.Safety)
	for _, name := range l.Flags {
		writeFlag(&b, name)
	}
	for _, name := range globalFlags {
		writeFlag(&b, name)
	}
	b.WriteString("\nExamples:\n")
	for _, ex := range l.Examples {
		fmt.Fprintf(&b, "  %s\n", ex)
	}
	return Result{Data: d, Text: b.String()}
}

func writeFlag(b *strings.Builder, name string) {
	f, _ := flagByName(name)
	head := "    --" + f.Name
	if f.Short != "" {
		head = "  -" + f.Short + ", --" + f.Name
	}
	if f.Type != "bool" {
		head += " " + f.Type
	}
	fmt.Fprintf(b, "%-26s %s\n", head, f.usage())
}

var tierSentence = map[tier.Tier]string{
	tier.TierRead:      "It only looks. An agent may run it.",
	tier.TierChange:    "It can be undone, or it only tightens. An agent may run it.",
	tier.TierProtected: "It changes a protected target. It needs a person's yes at the person check.",
	tier.TierDangerous: "It cannot be undone. It needs a person's yes at the person check.",
	tier.TierSafety:    "It turns off a check of Zoyya. It needs a person's yes.",
	tier.TierPerson:    "Only a person runs it. No flag opens it for an agent. zoyyad asks the person to confirm it each time: an admin's password in polkit's prompt, or a code typed on the terminal.",
}

// safetyCase is the help of a safety-tier case: zoyyad does not check that
// tier on its own yet, and the case falls under the person check meanwhile.
const safetyCase = "zoyyad does not check this case on its own yet; meanwhile a change in this case needs a person's yes at the person check."

// safetyLine is the Safety line of help, generated from the tier table: the
// base tier, and every case that needs more.
func safetyLine(k tier.Key) string {
	t, _ := tier.TierOf(k)
	var b strings.Builder
	b.WriteString("Safety: " + t.String() + ". " + tierSentence[t])
	for _, c := range tier.ConfirmsOf(k) {
		b.WriteString("\n  When " + c.When + ": ")
		switch {
		case c.Flag == "":
			b.WriteString("only a person runs it, confirmed by the person check.")
		case c.Tier == tier.TierSafety:
			b.WriteString(safetyCase)
		default:
			b.WriteString("a person runs it with `" + c.Flag + "` and confirms it at the person check; the flag alone is not enough, and an agent gets NEEDS_PERSON.")
		}
	}
	return b.String()
}
