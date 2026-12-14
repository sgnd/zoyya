package tier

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
		// The same directions as the config store's (internal/config, tightens):
		// a test there fails for a key this row does not name.
		{TierPerson, "", "the change is not one known to tighten (only these are: an allow-*, agent-read or show-other-users switch turned off, " +
			"a longer retention, a stricter mode but block-all; so mode silent-allow or block-all, profile, ask-scope, make-rules, " +
			"unknown-network, dns.*, a switch turned on and a shorter retention all need the person)"},
	},
	{Verb: "update"}: {
		{TierSafety, yes, "the version is older than the one installed"},
	},
	{Scope: "rule", Verb: "create"}: {
		{TierPerson, "", "the action is allow, or a deny covers any program and any host"},
	},
	{Scope: "rule", Verb: "edit"}: {
		ruleProtected,
		{TierPerson, "", "a deny becomes an allow, a deny rule is switched off, or a deny rule is narrowed (--host, --program, --expires, --priority=false)"},
	},
	{Scope: "rule", Verb: "remove"}: {
		ruleProtected,
		{TierDangerous, yes, "more than 3 rules are removed in one command"},
		{TierPerson, "", "the rule is a deny rule"},
	},
	{Scope: "rule", Area: "group", Verb: "edit"}: {
		{TierPerson, "", "a group that holds deny rules is switched off"},
		{TierPerson, "", "a profile is taken off the group (--rm-profile)"},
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
		{TierPerson, "", "the kind is allow"},
	},
	{Scope: "hostlist", Verb: "remove"}: {
		{TierPerson, "", "the list is a block list"},
	},
}
