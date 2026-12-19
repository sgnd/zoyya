package cli

import (
	"fmt"
	"strings"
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

func leafHelp(l Leaf) Result {
	tier, _ := TierOf(l.Key)
	d := helpData{
		Usage: usageLine(l), Short: l.Short, Tier: tier.String(), Safety: safetyLine(l.Key),
		Flags: l.Flags, Examples: l.Examples,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s\n\n%s\n\n%s\n\nFlags:\n", d.Usage, d.Short, d.Safety)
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
	fmt.Fprintf(b, "%-26s %s\n", head, f.Meaning)
}
