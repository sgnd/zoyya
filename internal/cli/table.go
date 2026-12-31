// Package cli is the command table of zoyya: every command that exists, the
// flags and release of each, and the routing from the words a caller types
// to the code behind them.
//
// The table is data. A command is added by adding a row here and a tier in
// internal/tier; a test fails when either is missing.
package cli

import (
	"slices"
	"strings"

	"github.com/sgnd/zoyya/internal/tier"
)

// Leaf is one command a caller can run.
type Leaf struct {
	Path     []string // the words as typed, before NAME and flags
	Key      tier.Key
	Release  string   // the release that first carries it
	Args     string   // the words after the path in the usage line
	Short    string   // one imperative phrase; person-only commands end with (person only)
	Long     string   // what it does and returns, and what its usage words mean
	Flags    []string // the flags of this command, without the global ones
	Examples []string
}

// Command is the path as one string: "rule group create".
func (l Leaf) Command() string { return strings.Join(l.Path, " ") }

// HasFlag reports whether the command has the flag, without the dashes.
func (l Leaf) HasFlag(name string) bool { return slices.Contains(l.Flags, name) }

const (
	v010 = "v0.1.0"
	v030 = "v0.3.0"
	v050 = "v0.5.0"
	v060 = "v0.6.0"
)

// row is a command as the table writes it. Flags lists the flags that belong
// to the command; --limit on a list and --dry-run on a command that changes
// are added from the verb and the tier. The long help is in longs.
type row struct {
	path     string
	release  string
	args     string
	short    string
	flags    []string
	examples []string
}

var rows = []row{
	// Built-ins: about zoyya or the whole machine.
	{"status", v010, "", "Show the state of Zoyya now", nil,
		[]string{"zoyya status", "zoyya status -o json"}},
	{"config show", v010, "", "Show every setting and its value", nil,
		[]string{"zoyya config show", "zoyya config show -o json"}},
	{"config get", v010, "KEY", "Show the value of one setting", nil,
		[]string{"zoyya config get mode", "zoyya config get retention"}},
	{"config set", v010, "KEY [VALUE]", "Change one setting", nil,
		[]string{"zoyya config set agent-read off", "zoyya config set retention 30d --dry-run", "zoyya config set mode  # print the choices"}},
	{"run", v060, "-- COMMAND...", "Run a command that may reach only the hosts you name", []string{"allow"},
		[]string{"zoyya run --allow github.com -- npm install", "zoyya run --allow example.com,*.github.com --dry-run -- curl example.com"}},
	{"export", v030, "FILE", "Write your rules to a new file", []string{"only", "kind"},
		[]string{"zoyya export rules-backup.toml", "zoyya export rules-backup.toml --only rules --kind user"}},
	{"import", v030, "FILE", "Add a file's rules, or apply a held hand edit (person only)", []string{"format", "only"},
		[]string{"zoyya import rules-backup.toml", "zoyya import list.lsrules --format lsrules --dry-run", "zoyya import lulu-rules.json --format lulu", "zoyya import opensnitch-rules.json --format opensnitch"}},
	{"update", v060, "", "Update Zoyya to the newest version", nil,
		[]string{"zoyya update", "zoyya update --dry-run"}},
	{"version", v010, "", "Show the zoyya version", nil,
		[]string{"zoyya version", "zoyya version -o json"}},
	{"schema", v010, "", "Print every command, flag and error code", nil,
		[]string{"zoyya schema", "zoyya schema -o json"}},
	{"doctor", v010, "", "Check the installation and say how to fix it", nil,
		[]string{"zoyya doctor", "zoyya doctor -o json"}},

	// zoyya's own nouns.
	{"service install", v010, "", "Install the service and its sensor", nil,
		[]string{"zoyya service install", "zoyya service install --dry-run"}},
	{"service uninstall", v010, "", "Remove the service and its data (person only)", []string{"keep-data"},
		[]string{"zoyya service uninstall --keep-data", "zoyya service uninstall --dry-run"}},
	{"service start", v010, "", "Start the service", nil,
		[]string{"zoyya service start", "zoyya service start --dry-run"}},
	{"service stop", v010, "", "Stop the service (person only)", nil,
		[]string{"zoyya service stop", "zoyya service stop --dry-run"}},
	{"service read", v010, "", "Show the log of Zoyya itself", []string{"debug", "follow", "since", "until"},
		[]string{"zoyya service read", "zoyya service read --debug dns --since 1h"}},

	{"service management add", v050, "", "Hand this device to an admin's signed policy (person only)", []string{"enrol", "policy", "admin-key", "ownership"},
		[]string{"zoyya service management add --enrol office.enrol", "zoyya service management add --policy https://example.com/zoyya/policy --admin-key main.pub,backup.pub --dry-run"}},
	{"service management remove", v050, "", "End the management of this device (person only)", nil,
		[]string{"zoyya service management remove", "zoyya service management remove --dry-run"}},
	{"service management show", v050, "", "Show who manages this device, what is locked, its key and the limits", nil,
		[]string{"zoyya service management show", "zoyya service management show -o json"}},
	{"service management status", v050, "", "Show the held policy, its age and the last fetch", nil,
		[]string{"zoyya service management status", "zoyya service management status -o json"}},
	{"service management update", v050, "", "Fetch the policy now and apply it when it is newer", nil,
		[]string{"zoyya service management update", "zoyya service management update --dry-run"}},
	{"service management check", v050, "", "Fail when no fresh policy reached this device", nil,
		[]string{"zoyya service management check", "zoyya service management check -o json"}},

	{"connection list", v010, "", "List the connections Zoyya has seen",
		[]string{"follow", "group", "find", "direction", "denied", "since", "until", "focus", "hide-self"},
		[]string{"zoyya connection list", "zoyya connection list --follow", "zoyya connection list --group program --since 1h --limit 20",
			"zoyya connection list --group server --since 5m  # counts the repeats --follow does not print again",
			"zoyya connection list --since 5m  # [address check]: a UDP connect that sent nothing, as glibc does to sort addresses",
			"zoyya connection list --group country --since 1d  # IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"}},
	{"connection show", v010, "NAME", "Show everything about one connection or program", nil,
		[]string{"zoyya connection show 12", "zoyya connection show Spotify"}},
	{"connection traffic list", v050, "", "List the bytes sent and received per time unit",
		[]string{"group", "since", "until"},
		[]string{"zoyya connection traffic list --group program", "zoyya connection traffic list --since 7d --limit 10"}},
	{"connection capture start", v060, "PROGRAM", "Record the traffic of one program to a file", []string{"via"},
		[]string{"zoyya connection capture start Spotify", "zoyya connection capture start curl --via Chrome --dry-run"}},
	{"connection capture stop", v060, "NAME", "Stop a recording", nil,
		[]string{"zoyya connection capture stop Spotify", "zoyya connection capture stop Spotify --dry-run"}},
	{"connection capture list", v060, "", "List the recordings", nil,
		[]string{"zoyya connection capture list", "zoyya connection capture list --limit 5"}},
	{"connection capture remove", v060, "NAME", "Remove a recording file", nil,
		[]string{"zoyya connection capture remove Spotify", "zoyya connection capture remove Spotify --dry-run"}},

	{"request list", v060, "", "List the questions that wait for an answer", nil,
		[]string{"zoyya request list", "zoyya request list --limit 5"}},
	{"request allow", v060, "REQUEST", "Allow a waiting question (person only)", []string{"scope", "expires", "children", "profile"},
		[]string{"zoyya request allow 1 --scope domain", "zoyya request allow 2 --expires 5m --dry-run"}},
	{"request deny", v060, "REQUEST", "Deny a waiting question (person only)", []string{"scope", "expires", "children", "profile"},
		[]string{"zoyya request deny 1 --scope host", "zoyya request deny 2 --expires 1h --dry-run"}},
	{"request shell", v060, "", "Answer waiting questions on an interactive screen (person only)", nil,
		[]string{"zoyya request shell", "zoyya request shell -o text"}},

	{"rule create", v030, "", "Create a rule for a program, a host or a port", append([]string{"connection"}, tier.RuleFields()...),
		[]string{
			"zoyya rule create --program Spotify --action deny",
			"zoyya rule create --program /usr/bin/curl --host example.com --action deny --dry-run",
			"zoyya rule create --connection 12 --action deny",
		}},
	{"rule edit", v030, "NAME", "Change a rule, or switch it off or on", tier.RuleEditFlags(),
		[]string{"zoyya rule edit 12 --port 443", "zoyya rule edit 12 --off --dry-run"}},
	{"rule list", v030, "", "List the rules in the order in which they win", []string{"kind", "find", "usage"},
		[]string{"zoyya rule list", "zoyya rule list --kind user --find Spotify"}},
	{"rule show", v030, "NAME", "Show one rule and why it is on or off", nil,
		[]string{"zoyya rule show 12", "zoyya rule show 12 -o json"}},
	{"rule remove", v030, "NAME...", "Remove one rule or more", nil,
		[]string{"zoyya rule remove 12", "zoyya rule remove 12 --dry-run", "zoyya rule remove 3 4 5 6 --yes  # after a person's yes"}},
	{"rule check", v030, "[FILE]", "Check the rules and list what can be tidied", nil,
		[]string{"zoyya rule check", "zoyya rule check rules.toml"}},

	{"rule group create", v060, "NAME", "Create a group of rules", nil,
		[]string{"zoyya rule group create streaming", "zoyya rule group create streaming --dry-run"}},
	{"rule group add", v060, "URL", "Subscribe to a group of rules at a URL (person only)", nil,
		[]string{"zoyya rule group add https://example.com/streaming.toml", "zoyya rule group add https://example.com/streaming.toml --dry-run"}},
	{"rule group edit", v060, "NAME", "Change a group, or switch it off or on", []string{"off", "add-profile", "rm-profile"},
		[]string{"zoyya rule group edit streaming --off", "zoyya rule group edit streaming --add-profile office --dry-run"}},
	{"rule group list", v060, "", "List the groups of rules", nil,
		[]string{"zoyya rule group list", "zoyya rule group list --limit 5"}},
	{"rule group show", v060, "NAME", "Show the rules of one group", nil,
		[]string{"zoyya rule group show streaming", "zoyya rule group show streaming -o json"}},
	{"rule group rename", v060, "NAME NEW_NAME", "Rename a group of rules", nil,
		[]string{"zoyya rule group rename streaming video", "zoyya rule group rename streaming video --dry-run"}},
	{"rule group remove", v060, "NAME", "Remove a group of rules (person only)", nil,
		[]string{"zoyya rule group remove streaming", "zoyya rule group remove streaming --dry-run"}},
	{"rule group update", v060, "[NAME]", "Fetch the newest version of a subscribed group", nil,
		[]string{"zoyya rule group update streaming", "zoyya rule group update --dry-run"}},

	{"profile create", v060, "NAME", "Create a profile", nil,
		[]string{"zoyya profile create office", "zoyya profile create public-wifi --dry-run"}},
	{"profile edit", v060, "NAME", "Change a profile", []string{"add-group", "rm-group", "protected"},
		[]string{"zoyya profile edit office --add-group streaming", "zoyya profile edit public-wifi --protected --dry-run"}},
	{"profile list", v060, "", "List the profiles and mark the active one", nil,
		[]string{"zoyya profile list", "zoyya profile list --limit 5"}},
	{"profile show", v060, "NAME", "Show the settings and rules of one profile", nil,
		[]string{"zoyya profile show office", "zoyya profile show office -o json"}},
	{"profile rename", v060, "NAME NEW_NAME", "Rename a profile", nil,
		[]string{"zoyya profile rename office work", "zoyya profile rename office work --dry-run"}},
	{"profile remove", v060, "NAME", "Remove a profile (person only)", nil,
		[]string{"zoyya profile remove office", "zoyya profile remove office --dry-run"}},

	{"profile network list", v060, "", "List the networks the computer joined and their profiles", nil,
		[]string{"zoyya profile network list", "zoyya profile network list --limit 5"}},
	{"profile network show", v060, "NAME", "Show one network", nil,
		[]string{"zoyya profile network show cafe-wifi", "zoyya profile network show cafe-wifi -o json"}},
	{"profile network edit", v060, "NAME", "Choose the profile that a network uses", []string{"profile"},
		[]string{"zoyya profile network edit cafe-wifi --profile public-wifi", "zoyya profile network edit cafe-wifi --profile public-wifi --dry-run"}},
	{"profile network remove", v060, "NAME", "Forget a network (person only)", nil,
		[]string{"zoyya profile network remove cafe-wifi", "zoyya profile network remove cafe-wifi --dry-run"}},

	{"hostlist add", v060, "FILE|URL", "Add a list of hosts to block or to allow", []string{"kind"},
		[]string{"zoyya hostlist add ads", "zoyya hostlist add trackers --kind block --dry-run"}},
	{"hostlist list", v060, "", "List the host lists and how many hosts each holds", []string{"kind", "available"},
		[]string{"zoyya hostlist list", "zoyya hostlist list --available"}},
	{"hostlist show", v060, "NAME", "Show the hosts of one list and how often each matched", nil,
		[]string{"zoyya hostlist show ads", "zoyya hostlist show ads -o json"}},
	{"hostlist remove", v060, "NAME", "Remove a host list", nil,
		[]string{"zoyya hostlist remove ads", "zoyya hostlist remove ads --dry-run"}},
	{"hostlist update", v060, "[NAME]", "Fetch the newest version of a host list", nil,
		[]string{"zoyya hostlist update ads", "zoyya hostlist update --dry-run"}},

	{"dns status", v060, "", "Show the resolvers and how often each answered", nil,
		[]string{"zoyya dns status", "zoyya dns status -o json"}},
	{"dns list", v060, "", "List the name lookups", []string{"since", "until", "find", "follow"},
		[]string{"zoyya dns list", "zoyya dns list --since 1h --find example.com"}},

	// About zoyya.
	{"agent skill install", v060, "[AGENT]", "Write the Zoyya skill for an AI agent", nil,
		[]string{"zoyya agent skill install", "zoyya agent skill install --dry-run"}},
	{"agent skill uninstall", v060, "[AGENT]", "Remove the Zoyya skill of an AI agent", nil,
		[]string{"zoyya agent skill uninstall", "zoyya agent skill uninstall --dry-run"}},
	{"agent mcp start", v060, "", "Start the local MCP server", nil,
		[]string{"zoyya agent mcp start", "zoyya agent mcp start --dry-run"}},
	{"agent mcp stop", v060, "", "Stop the local MCP server", nil,
		[]string{"zoyya agent mcp stop", "zoyya agent mcp stop --dry-run"}},

	{"audit list", v010, "", "List the changes to rules, lists and settings", []string{"since", "until", "who"},
		[]string{"zoyya audit list", "zoyya audit list --who agent --since 7d"}},
	{"audit show", v060, "NAME", "Show one change in full", nil,
		[]string{"zoyya audit show 40", "zoyya audit show 40 -o json"}},
	{"audit export", v060, "FILE", "Write the record of changes to a file", []string{"since", "until"},
		[]string{"zoyya audit export audit.json", "zoyya audit export audit.json --since 7d"}},
	{"audit check", v010, "", "Check that the record of changes was not altered", nil,
		[]string{"zoyya audit check", "zoyya audit check -o json"}},
}

// groupShort is the Short of every word that is not a command itself, keyed
// by its path; the empty path is zoyya.
var groupShort = map[string]string{
	"":                   "A per-program firewall and network monitor",
	"config":             "Settings of Zoyya: show, get, set",
	"service":            "The service on this computer: install, start, stop, read log",
	"service management": "The admin's signed policy: add, show, status, update, check",
	"connection":         "Connections Zoyya has seen: list, show, record traffic",
	"connection traffic": "Bytes sent and received: list per time unit",
	"connection capture": "Packet recordings: start, stop, list, remove",
	"request":            "Questions that wait for an answer: list, allow, deny",
	"rule":               "Rules for programs and hosts: create, edit, list, check",
	"rule group":         "Rules that switch on and off together: create, add, edit, list",
	"profile":            "Named rule sets: create, edit, list, show",
	"profile network":    "Networks the computer joined: list, show, edit, remove",
	"hostlist":           "Lists of blocked or allowed hosts: add, list, update, remove",
	"dns":                "Encrypted DNS: the resolvers and the lookups",
	"agent":              "AI agent support: install the skill, run the MCP server",
	"agent skill":        "The Zoyya skill for AI agents: install, uninstall",
	"agent mcp":          "The local MCP server: start, stop",
	"audit":              "The record of every change: list, show, export, check",
}

// topGroups are the headings of the top-level help, in order; a name sits in
// exactly one.
var topGroups = []struct {
	title string
	names []string
}{
	{"Built-in", []string{"status", "config", "run", "export", "import", "update", "version", "schema"}},
	{"Zoyya's own", []string{"service", "connection", "request", "rule", "profile", "hostlist", "dns"}},
	{"About Zoyya", []string{"agent", "audit", "doctor"}},
}

// startHere are the five commands of the first use, in order, as a person
// types them: sudo in front of the one that needs admin rights. Each is
// built (a test pins it), each is a choice of the picker, and none sets a
// mode until the modes that hold back or ask are built.
var startHere = []string{
	"sudo zoyya service install",
	"zoyya status",
	"zoyya connection list --follow",
	"zoyya connection list --group program",
	"zoyya doctor",
}

var leaves = buildLeaves()

func buildLeaves() []Leaf {
	ls := make([]Leaf, 0, len(rows))
	for _, r := range rows {
		path := strings.Fields(r.path)
		key := tier.KeyOfPath(path)
		flags := slices.Clone(r.flags)
		if key.Verb == "list" {
			flags = append(flags, "limit")
		}
		if t, ok := tier.TierOf(key); ok && t != tier.TierRead && key.Verb != "shell" {
			flags = append(flags, "dry-run")
		}
		ls = append(ls, Leaf{
			Path: path, Key: key, Release: r.release, Args: r.args, Short: r.short, Long: longs[r.path],
			Flags: flags, Examples: r.examples,
		})
	}
	return ls
}

// Leaves returns every command in the table, in table order.
func Leaves() []Leaf { return slices.Clone(leaves) }

// TopLevel returns the first word of every command: the closed top level.
func TopLevel() []string {
	var names []string
	for _, l := range leaves {
		if !slices.Contains(names, l.Path[0]) {
			names = append(names, l.Path[0])
		}
	}
	return names
}
