package cli

import (
	"slices"
	"strings"
)

// Tier says what an agent may do with a command. The tiers are ordered from
// the loosest to the strictest.
type Tier int

const (
	TierRead      Tier = iota + 1 // looks only
	TierChange                    // reversible, or only zoyya's own list, and it tightens
	TierProtected                 // a change to a rule or profile marked --protected
	TierDangerous                 // cannot be undone
	TierSafety                    // turns off one of zoyya's own checks
	TierPerson                    // no flag opens it: a person runs it
)

func (t Tier) String() string {
	switch t {
	case TierRead:
		return "read"
	case TierChange:
		return "change"
	case TierProtected:
		return "protected"
	case TierDangerous:
		return "dangerous"
	case TierSafety:
		return "safety"
	case TierPerson:
		return "person"
	}
	return "unknown"
}

// Confirm is a case in which a command needs more than its base tier: the
// stricter tier, the flag a person's yes takes (none for a person row: no
// flag opens it) and the case in plain words.
type Confirm struct {
	Tier Tier
	Flag string
	When string
}

// TierOf returns the base tier of a key. ok is false when the key has no row.
func TierOf(k Key) (Tier, bool) {
	t, ok := tierRows()[k]
	return t, ok
}

// ConfirmsOf returns the cases in which the command needs more than its base
// tier, loosest first.
func ConfirmsOf(k Key) []Confirm { return confirmRows[k] }

// AdminOf says whether the command needs admin rights. Reading needs none;
// every change does, apart from the commands in noAdmin.
func AdminOf(k Key) bool {
	t, ok := TierOf(k)
	if !ok || t == TierRead {
		return false
	}
	for _, e := range noAdmin {
		if e == k {
			return false
		}
	}
	return true
}

// noAdmin are the commands that change only the person's own files or start
// nothing on the system: running a command with a list of hosts, the agent
// skill files and the local MCP server.
var noAdmin = []Key{
	{Verb: "run"},
	{Scope: "agent", Area: "skill", Verb: "install"},
	{Scope: "agent", Area: "skill", Verb: "uninstall"},
	{Scope: "agent", Area: "mcp", Verb: "start"},
	{Scope: "agent", Area: "mcp", Verb: "stop"},
}

// A row is the strictest tier a command has when nothing is known about its
// arguments, unless it can tighten: then the row is the tier of the tightening
// case and confirmRows names the cases that need more. Loosening is
// person-only for an agent, whatever flags it carries.
var tierTable = map[Key]Tier{
	// Built-ins.
	{Verb: "status"}:  TierRead,
	{Verb: "run"}:     TierChange,
	{Verb: "export"}:  TierRead,
	{Verb: "import"}:  TierPerson, // it may add allow rules
	{Verb: "update"}:  TierChange,
	{Verb: "version"}: TierRead,
	{Verb: "schema"}:  TierRead,
	{Verb: "doctor"}:  TierRead,

	{Scope: "config", Verb: "show"}: TierRead,
	{Scope: "config", Verb: "get"}:  TierRead,
	{Scope: "config", Verb: "set"}:  TierChange,

	// The service.
	{Scope: "service", Verb: "install"}:   TierChange,
	{Scope: "service", Verb: "uninstall"}: TierPerson, // it removes the firewall
	{Scope: "service", Verb: "start"}:     TierChange,
	{Scope: "service", Verb: "stop"}:      TierPerson, // it opens the network
	{Scope: "service", Verb: "read"}:      TierRead,

	// Connections.
	{Scope: "connection", Verb: "list"}:                    TierRead,
	{Scope: "connection", Verb: "show"}:                    TierRead,
	{Scope: "connection", Area: "traffic", Verb: "list"}:   TierRead,
	{Scope: "connection", Area: "capture", Verb: "start"}:  TierChange,
	{Scope: "connection", Area: "capture", Verb: "stop"}:   TierChange,
	{Scope: "connection", Area: "capture", Verb: "list"}:   TierRead,
	{Scope: "connection", Area: "capture", Verb: "remove"}: TierChange,

	// Waiting questions: an agent never answers one.
	{Scope: "request", Verb: "list"}:  TierRead,
	{Scope: "request", Verb: "allow"}: TierPerson,
	{Scope: "request", Verb: "deny"}:  TierPerson,
	{Scope: "request", Verb: "shell"}: TierPerson,

	// Rules.
	{Scope: "rule", Verb: "create"}: TierChange,
	{Scope: "rule", Verb: "edit"}:   TierChange,
	{Scope: "rule", Verb: "list"}:   TierRead,
	{Scope: "rule", Verb: "show"}:   TierRead,
	{Scope: "rule", Verb: "remove"}: TierChange,
	{Scope: "rule", Verb: "check"}:  TierRead,

	{Scope: "rule", Area: "group", Verb: "create"}: TierChange,
	{Scope: "rule", Area: "group", Verb: "add"}:    TierPerson, // the outside rules may allow
	{Scope: "rule", Area: "group", Verb: "edit"}:   TierChange,
	{Scope: "rule", Area: "group", Verb: "list"}:   TierRead,
	{Scope: "rule", Area: "group", Verb: "show"}:   TierRead,
	{Scope: "rule", Area: "group", Verb: "rename"}: TierChange,
	{Scope: "rule", Area: "group", Verb: "remove"}: TierPerson, // it takes out deny rules
	{Scope: "rule", Area: "group", Verb: "update"}: TierChange,

	// Profiles.
	{Scope: "profile", Verb: "create"}: TierChange,
	{Scope: "profile", Verb: "edit"}:   TierChange,
	{Scope: "profile", Verb: "list"}:   TierRead,
	{Scope: "profile", Verb: "show"}:   TierRead,
	{Scope: "profile", Verb: "rename"}: TierChange,
	{Scope: "profile", Verb: "remove"}: TierPerson, // the machine may fall back to a looser profile

	{Scope: "profile", Area: "network", Verb: "list"}:   TierRead,
	{Scope: "profile", Area: "network", Verb: "show"}:   TierRead,
	{Scope: "profile", Area: "network", Verb: "edit"}:   TierChange,
	{Scope: "profile", Area: "network", Verb: "remove"}: TierPerson, // the network may fall back to a looser profile

	// Host lists.
	{Scope: "hostlist", Verb: "add"}:    TierChange,
	{Scope: "hostlist", Verb: "list"}:   TierRead,
	{Scope: "hostlist", Verb: "show"}:   TierRead,
	{Scope: "hostlist", Verb: "remove"}: TierChange,
	{Scope: "hostlist", Verb: "update"}: TierChange,

	// Encrypted DNS.
	{Scope: "dns", Verb: "status"}: TierRead,
	{Scope: "dns", Verb: "list"}:   TierRead,

	// Agents. The MCP server serves only read commands and the commands that
	// tighten, with the same tiers.
	{Scope: "agent", Area: "skill", Verb: "install"}:   TierChange,
	{Scope: "agent", Area: "skill", Verb: "uninstall"}: TierChange,
	{Scope: "agent", Area: "mcp", Verb: "start"}:       TierChange,
	{Scope: "agent", Area: "mcp", Verb: "stop"}:        TierChange,

	// The record of changes. It cannot be switched off: there is no command for it.
	{Scope: "audit", Verb: "list"}:   TierRead,
	{Scope: "audit", Verb: "show"}:   TierRead,
	{Scope: "audit", Verb: "export"}: TierRead,
	{Scope: "audit", Verb: "check"}:  TierRead,
}

func tierRows() map[Key]Tier { return tierTable }

// ruleEditAgentFlags are the flags of rule edit an agent may use: they change
// nothing a rule matches or does. Every other flag can loosen (a field changed
// on a deny rule can narrow it, on an allow rule can widen it, and --off can
// switch either kind), so the person row of rule edit names it.
var ruleEditAgentFlags = []string{"note", "protected", "dry-run"}

// ruleEditPerson is the person row of rule edit: every flag but those an
// agent may use. A new rule field lands in it without a change here.
func ruleEditPerson() Confirm {
	var fs []string
	for _, f := range ruleEditFlags {
		if !slices.Contains(ruleEditAgentFlags, f) {
			fs = append(fs, "--"+f)
		}
	}
	return Confirm{TierPerson, "", "the edit changes what the rule matches or does, moves it to another group or profile, " +
		"or switches it off or on, so it can narrow a deny rule or widen an allow rule (" + strings.Join(fs, ", ") + ")"}
}

const yes = "--yes"

var (
	ruleProtected    = Confirm{TierProtected, yes, "the rule is protected"}
	profileProtected = Confirm{TierProtected, yes, "the profile is protected"}
)

// confirmRows are the cases in which a command needs more than its base tier.
// A person row has no flag: for an agent no flag lifts it, and the hint names
// the command the person runs.
var confirmRows = map[Key][]Confirm{
	{Scope: "config", Verb: "set"}: {
		{TierSafety, yes, "retention is set below the shown minimum"},
		{TierPerson, "", "the key loosens (mode silent-allow, profile, an allow-* key, agent-read on, make-rules on) or mode is block-all"},
	},
	{Verb: "run"}: {
		{TierPerson, "", "hosts are named with --allow, which the command may reach where a rule denies or asks"},
	},
	{Verb: "update"}: {
		{TierSafety, yes, "the version is older than the one installed"},
	},
	{Scope: "rule", Verb: "create"}: {
		{TierPerson, "", "the action is allow (--action allow), or a deny covers any program and any host"},
	},
	{Scope: "rule", Verb: "edit"}: {
		ruleProtected,
		ruleEditPerson(),
	},
	{Scope: "rule", Verb: "remove"}: {
		ruleProtected,
		{TierDangerous, yes, "more than 3 rules are removed in one command"},
		{TierPerson, "", "the rule is a deny rule"},
	},
	{Scope: "rule", Area: "group", Verb: "edit"}: {
		{TierPerson, "", "a group that holds deny rules is switched off (--off)"},
		{TierPerson, "", "a group is switched on (--off=false), so the allow rules in it apply again"},
		{TierPerson, "", "a profile is taken off the group (--rm-profile)"},
		{TierPerson, "", "the group is put in a profile (--add-profile), so the allow rules in it apply there"},
	},
	{Scope: "profile", Verb: "edit"}: {
		profileProtected,
		{TierPerson, "", "groups are put in or taken out of the profile (--add-group, --rm-group)"},
	},
	{Scope: "profile", Area: "network", Verb: "edit"}: {
		{TierPerson, "", "a profile is chosen for the network (--profile)"},
	},
	{Scope: "profile", Verb: "rename"}: {profileProtected},
	{Scope: "hostlist", Verb: "add"}: {
		{TierPerson, "", "the kind is allow (--kind allow)"},
	},
	{Scope: "hostlist", Verb: "remove"}: {
		{TierPerson, "", "the list is a block list"},
	},
}

var tierSentence = map[Tier]string{
	TierRead:      "It only looks. An agent may run it.",
	TierChange:    "It can be undone, or it only tightens. An agent may run it.",
	TierProtected: "It changes a protected target. It needs a person's yes.",
	TierDangerous: "It cannot be undone. It needs a person's yes.",
	TierSafety:    "It turns off a check of zoyya. It needs a person's yes.",
	TierPerson:    "Only a person runs it. No flag opens it for an agent.",
}

// safetyLine is the Safety line of help, generated from the tier table: the
// base tier, and every case that needs more.
func safetyLine(k Key) string {
	t, _ := TierOf(k)
	var b strings.Builder
	b.WriteString("Safety: " + t.String() + ". " + tierSentence[t])
	for _, c := range ConfirmsOf(k) {
		b.WriteString("\n  When " + c.When + ": ")
		if c.Flag == "" {
			b.WriteString("only a person runs it.")
		} else {
			b.WriteString("needs `" + c.Flag + "` after a person's yes.")
		}
	}
	return b.String()
}
