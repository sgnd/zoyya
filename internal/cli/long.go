package cli

// ruleSoon names the flags and values of a rule that zoyyad refuses as not
// built, and the action that does not do its whole job yet.
const ruleSoon = "`--profile`, `--group`, `--direction incoming` and `--expires` with `quit`, `logout` or `restart` are Coming soon. " +
	"`--action ask` stops the connection as `deny` does for now: asking is Coming soon."

// longs is the long help of every command, keyed by its path: what the
// command does and returns, and what its usage words mean. The table takes
// it into Leaf.Long. A test holds it to the table: every command has one,
// each word of its usage is explained, and each flag and command it names
// exists.
var longs = map[string]string{
	// Built-ins.
	"status": "Shows whether zoyyad runs, the mode in force and what happens to connections when zoyyad stops, " +
		"the profile, the rules in force, the state of each config file and of the log, and who zoyyad takes you for.",
	"config show": "Lists every setting with its value, and marks a stored value that is not in force.",
	"config get":  "Shows one setting. KEY is its name, such as `mode` or `retention`; `zoyya config show` lists them all.",
	"config set": "Sets KEY to VALUE. With no VALUE it prints the values the setting takes and changes nothing. " +
		"Some changes need a person: the safety cases of the command name them.",
	"run": "Runs COMMAND and lets it reach only the hosts named with `--allow`. Every word after the two dashes belongs to COMMAND.",
	"export": "Writes the rules of this computer to FILE, in the order of rules.toml, with their ids and whether each is on. " +
		"FILE must be new: export never writes over a file. `--only settings` and every `--kind` but `user` are Coming soon.",
	"import": "Reads the rules in FILE and adds each one after your own, with a new id. A rule like one you have is left out and counted. " +
		"`--format` names the format of FILE: `zoyya` (the default, what export writes) or another program's format, as the flag lists them. " +
		"It prints the command that removes the added rules again. " +
		"Given the rules.toml or config.toml of zoyyad itself while parts of a hand edit are held, it applies that edit instead. `--only settings` is Coming soon.",
	"update":  "Fetches the newest version of Zoyya and installs it.",
	"version": "Shows the version of the zoyya command itself. `zoyya status` shows the version of zoyyad.",
	"schema": "Prints the catalogue of the command line. With `--output json` it holds every command with its usage, help, flags, " +
		"examples and safety tier, the global flags, and every exit and error code; as text it lists the commands with their tiers.",
	"doctor": "Checks zoyyad, the folder it answers in, its state folder, the config files and the record of changes, and gives a fix for each fault. " +
		"When zoyyad does not answer it says so and gives the checks it could make alone.",

	// Zoyya's own nouns.
	"service install": "Installs the service, enables it at boot and starts it. A second run on the same files changes nothing.",
	"service uninstall": "Stops the service, takes it off the boot, detaches its programs from the kernel, which opens the network, " +
		"and deletes the rules, settings and log. `--keep-data` keeps those three. The files of a package stay: the answer names the command that removes them.",
	"service start": "Starts zoyyad and waits until it is ready.",
	"service stop": "Stops zoyyad after it wrote the stop to the record of changes. Until it starts again everything passes in the mode `silent-allow`, " +
		"and only DNS and localhost pass in a strict mode. It starts again with `sudo zoyya service start` and at the next boot.",
	"service read": "Shows the log of zoyyad: what the service did, never connections. It holds at most the newest 10,000 lines; " +
		"`--since` and `--until` narrow it, and `--follow` prints new lines as they come. `--debug` is Coming soon.",

	"service management add": "Links this device to the place of a policy and to the admin keys that sign it, fetches the policy and applies it. " +
		"Give `--enrol` with the file the admin sent, or `--policy` with at least two `--admin-key` files. " +
		"The rules and settings of the policy then win over your own.",
	"service management remove": "Ends the management of this device: the rules and settings of the admin's policy no longer apply.",
	"service management show": "Shows who manages this device, which rules and settings the policy locks, the fingerprint of the device key, " +
		"what is reported and what happens while zoyyad is stopped.",
	"service management status": "Shows the policy this device holds, its age, and when it was last fetched and with what result.",
	"service management update": "Fetches the policy now instead of at the next daily fetch. Only a newer version signed by the pinned keys applies; " +
		"otherwise the held policy stays in force.",
	"service management check": "Fails when no good policy reached this device for 7 days, or when the held one is past its own age limit. " +
		"It is meant for the admin's own checks.",

	"connection list": "Lists the connections zoyyad recorded, the newest 100 unless `--limit` says otherwise. " +
		"`--group` counts them per `program`, `domain`, `server` or `country` instead, and `--follow` prints new ones until Ctrl-C. " +
		"Root sees every account's connections, any other account its own, unless the setting `show-other-users` is on. An AI agent sees only its own account's, whatever that setting says, unless it runs as root. `--denied` is Coming soon.",
	"connection show": "Shows one connection or one program. NAME is the number of a connection in `zoyya connection list`, or a program: " +
		"its path or the last part of it, such as `curl`. It says where the host name came from, the program's parents and file, and its counts.",
	"connection traffic list": "Lists the bytes that programs sent and received per minute, hour or day, the oldest first; the unit follows the range. " +
		"Without `--since` it reads the last day. `--group program` sums the range per program instead.",
	"connection capture start": "Records the packets of PROGRAM to a file until the recording is stopped. " +
		"`--via` records only what PROGRAM does for the program it names.",
	"connection capture stop":   "Stops a recording and keeps its file. NAME is the recording, as `zoyya connection capture list` shows it.",
	"connection capture list":   "Lists the recordings that `sudo zoyya connection capture start` made.",
	"connection capture remove": "Deletes the file of a recording. NAME is the recording, as `zoyya connection capture list` shows it.",

	"request list": "Lists the connections that wait for an answer, one line per program, each with a short number.",
	"request allow": "Lets a waiting connection pass and makes a rule of the answer. REQUEST is its number in `zoyya request list`. " +
		"`--scope` says how wide the rule is and `--expires` how long it lasts.",
	"request deny": "Stops a waiting connection and makes a rule of the answer. REQUEST is its number in `zoyya request list`. " +
		"`--scope` says how wide the rule is and `--expires` how long it lasts.",
	"request shell": "Opens a screen that shows each waiting question as it comes and takes your answer.",

	"rule create": "Adds a rule after your other rules and prints the command that removes it again. " +
		"The flags say which program it is about, where the connection goes and what `--action` to take. `--expires` makes it temporary. " +
		ruleSoon + " So is `--connection`.",
	"rule edit": "Changes only the fields you name and prints the command that puts the rule back. NAME is the number or the id of the rule. " +
		"`--off` switches it off, `--off=false` on again. " + ruleSoon,
	"rule list": "Lists the rules in the order in which they win, each with its fields as flags. `--find` keeps those whose fields hold a text, " +
		"and `--kind user` those of this computer. The other kinds and `--usage` are Coming soon.",
	"rule show": "Shows one rule, why it is on or off, and what `zoyya rule check` says about it. NAME is the number or the id of the rule.",
	"rule remove": "Removes rules and prints the commands that create them again. Each NAME is the number or the id of a rule. " +
		"An id is safer than a number: a number moves when a rule above it is removed.",
	"rule check": "Names what can be tidied in the rules in force, such as a rule whose end time passed. " +
		"With FILE it checks a file of rules instead, without zoyyad.",

	"rule group create": "Creates an empty group: rules that switch on and off together. NAME is what you call it.",
	"rule group add":    "Fetches a group of rules from URL and keeps it up to date from there. Its rules arrive with their own actions, so it may allow connections.",
	"rule group edit": "Switches a group off with `--off` and on with `--off=false`, or puts it in or takes it out of profiles. " +
		"NAME is the group.",
	"rule group list":   "Lists the groups of rules.",
	"rule group show":   "Shows the rules of one group. NAME is the group.",
	"rule group rename": "Gives the group NAME the name NEW_NAME. Its rules stay as they are.",
	"rule group remove": "Removes a group with the rules in it. NAME is the group.",
	"rule group update": "Fetches the newest version of a group from the URL it came from. NAME is the group; without it every subscribed group is fetched.",

	"profile create": "Creates a profile: a named set of rules with its own settings. NAME is what you call it.",
	"profile edit": "Puts groups of rules in a profile or takes them out, or marks it with `--protected`, so that a later change needs a person. " +
		"NAME is the profile.",
	"profile list":   "Lists the profiles and marks the one in force.",
	"profile show":   "Shows the settings and the rules of one profile. NAME is the profile.",
	"profile rename": "Gives the profile NAME the name NEW_NAME. Its rules and settings stay as they are.",
	"profile remove": "Removes a profile. NAME is the profile. The default profile cannot be removed.",

	"profile network list":   "Lists the networks this computer joined and the profile each one picks.",
	"profile network show":   "Shows one network and the profile it picks. NAME is the network.",
	"profile network edit":   "Chooses the profile that is used on a network, with `--profile`. NAME is the network.",
	"profile network remove": "Forgets a network and the profile chosen for it. NAME is the network.",

	"hostlist add": "Adds a list of hosts from a FILE on this computer or from a URL. `--kind block`, the default, stops its hosts; " +
		"`--kind allow` lets them pass whatever the rules say, unless a block list has them too.",
	"hostlist list":   "Lists the host lists and how many hosts each holds. `--available` shows the lists that ship with Zoyya instead.",
	"hostlist show":   "Shows the hosts of one list and how often each matched. NAME is the list.",
	"hostlist remove": "Removes a host list. NAME is the list.",
	"hostlist update": "Fetches the newest version of a host list from where it came. NAME is the list; without it every list is fetched.",

	"dns status": "Shows the encrypted DNS resolvers in use and how often each one answered or failed.",
	"dns list":   "Lists the names that programs looked up. `--find` keeps those that hold a text, and `--follow` prints new ones until Ctrl-C.",

	// About Zoyya.
	"agent skill install": "Writes the skill that teaches an AI agent to use zoyya, as `zoyya/SKILL.md` in the skill folder of your home. " +
		"AGENT is `claude` (`~/.claude/skills`), or `codex`, `cursor` or `gemini`, which share `~/.agents/skills`; without it both folders get the skill. " +
		"Run it again after an update of Zoyya. It names each file and folder it writes, follows no link, " +
		"and writes nothing when a file there is not as zoyya wrote it. Restart the agent afterwards.",
	"agent skill uninstall": "Removes the skill file that `zoyya agent skill install` wrote, and its folder when nothing else is in it. " +
		"AGENT is `claude`, or `codex`, `cursor` or `gemini`, which share one file; without it the skill is removed for all of them. " +
		"A file that zoyya did not write, or that was changed since, stays and is named.",
	"agent mcp start": "Starts an MCP server on this computer that offers an AI agent the commands it may run, with the same safety tiers.",
	"agent mcp stop":  "Stops the MCP server of this computer.",

	"audit list": "Lists the record of changes, the newest 100 rows unless `--limit` says otherwise: each change and its outcome, " +
		"each answer of the person check, and the reads of connections, traffic and this record by a caller that may be an AI agent, " +
		"repeats counted together. `--who` keeps one kind of author.",
	"audit show":   "Shows one row of the record of changes in full. NAME is its number in `zoyya audit list`.",
	"audit export": "Writes the record of changes to FILE. `--since` and `--until` narrow it.",
	"audit check": "Walks the record of changes from its oldest row to its newest and says how many rows it holds. " +
		"A row that does not fit the one before it fails with AUDIT_INVALID.",
}
