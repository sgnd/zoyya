package tier

import (
	"slices"
	"strings"
)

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

	// Management: the link of this device to one policy place and its
	// pinned admin keys. On a managed device zoyyad refuses a second add,
	// service stop and service uninstall with MANAGED_LOCKED.
	{Scope: "service", Area: "management", Verb: "add"}:    TierPerson, // it hands the device to whoever holds the admin keys
	{Scope: "service", Area: "management", Verb: "remove"}: TierPerson, // it ends the company rules
	{Scope: "service", Area: "management", Verb: "show"}:   TierRead,
	{Scope: "service", Area: "management", Verb: "status"}: TierRead,
	{Scope: "service", Area: "management", Verb: "update"}: TierChange, // it applies only a newer policy the pinned keys signed
	{Scope: "service", Area: "management", Verb: "check"}:  TierRead,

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

var ruleFields = []string{
	"program", "via", "children", "identity", "signed", "owner", "account", "direction", "host", "ip", "net",
	"match", "port", "protocol", "action", "expires", "priority", "protected", "profile", "group", "note",
}

// ruleEditFlags are the flags of rule edit: every field, and --off.
var ruleEditFlags = append([]string{"off"}, ruleFields...)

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
		{TierSafety, yes, "retention is set below a minimum (Coming soon)"},
		// The same directions as the config store's (internal/config, tightens):
		// a test there fails for a key this row does not name.
		{TierPerson, "", "the change is not one known to tighten (only these are: an agent-read or show-other-users switch turned off, " +
			"a longer retention); so every mode change, mode block-all's confirmation, profile, agent-read on, show-other-users on, " +
			"allow-dns or allow-localhost turned on or off " +
			"and a shorter retention need the person, and so will make-rules on or off, the other allow-* switches turned on, ask-scope, " +
			"unknown-network and dns.* once they are built. Until then mode ask, and those keys, answer NOT_BUILT: Coming soon"},
	},
	{Verb: "run"}: {
		{TierPerson, "", "hosts are named with --allow, which the command may reach where a rule denies or asks"},
	},
	{Verb: "update"}: {
		{TierSafety, yes, "the version is older than the one installed"},
	},
	{Scope: "rule", Verb: "create"}: {
		{TierPerson, "", "the action is allow (--action allow), or a deny or ask rule covers any program and any host"},
	},
	{Scope: "rule", Verb: "edit"}: {
		ruleProtected,
		ruleEditPerson(),
	},
	{Scope: "rule", Verb: "remove"}: {
		ruleProtected,
		{TierDangerous, yes, "more than 3 rules are removed in one command"},
		{TierPerson, "", "the rule is a deny rule or an ask rule"},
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
