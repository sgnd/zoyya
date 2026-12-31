package cli

// Flag is one row of the flag dictionary: a name has one meaning and one
// type in every command.
type Flag struct {
	Name    string
	Short   string // one letter, or empty
	Type    string // bool, int, string, list, word, when, span
	Meaning string
}

// listForm ends the help of every list flag: a flag is given once, so the
// values of a list go into one word.
const listForm = "; separate several with commas: a,b"

// usage is the help of the flag: its meaning and, for a list, the comma form.
func (f Flag) usage() string {
	if f.Type == "list" {
		return f.Meaning + listForm
	}
	return f.Meaning
}

// globalFlags are accepted by every command. The three approval flags carry
// a person's yes; no other flag may do what they do.
var globalFlags = []string{"output", "help", "yes", "allow-dangerous", "reveal"}

// approvalFlags carry a person's yes. They take no value: --yes=false is a
// usage error, never a "no" that a presence check would read as a yes. A
// flag only names the change the person means; the person check confirms it.
var approvalFlags = []string{"yes", "allow-dangerous", "reveal"}

// flagDefs is the dictionary. A command lists the flag names it has in the
// table; a test fails for a name that is not here. A short letter keeps one
// meaning: -o, -y, -h, -f, -n.
var flagDefs = []Flag{
	{"output", "o", "word", "text or json; JSON by default when piped"},
	{"help", "h", "bool", "show the next words, or the help of the command"},
	{"yes", "y", "bool", "a person's yes; the person check (an admin's password or a typed code) confirms it, never the flag alone"},
	{"allow-dangerous", "", "bool", "will carry a person's yes to a change that cannot be undone; no change asks for it yet"},
	{"reveal", "", "bool", "will carry a person's yes to show a secret value; no command reads it yet"},
	{"limit", "n", "int", "the most rows to show; 0 means no limit"},
	{"since", "", "when", "from this point in time (30m, 7d, today, a date)"},
	{"until", "", "when", "up to this point in time"},
	{"expires", "", "span", "how long it lasts: a span such as 5m, or quit, logout, restart, never"},
	{"follow", "f", "bool", "stream new lines until Ctrl-C"},
	{"dry-run", "", "bool", "print the change and the approvals it needs, change nothing"},
	{"kind", "", "list", "which kind of rule or list"},
	{"only", "", "list", "only these parts"},
	{"group", "", "word", "the grouping of a read, or the rule group of a rule"},
	{"add-group", "", "list", "put these groups in"},
	{"rm-group", "", "list", "take these groups out"},
	{"add-profile", "", "list", "put these profiles in"},
	{"rm-profile", "", "list", "take these profiles out"},
	{"off", "", "bool", "switch it off; --off=false switches it on"},
	{"protected", "", "bool", "a change to it needs a person"},
	{"profile", "", "string", "the profile the rule or answer belongs to"},
	{"note", "", "string", "a note for the person who reads it later"},
	{"priority", "", "bool", "the rule wins over every rule that is not a priority"},
	{"find", "", "string", "search text"},
	{"connection", "", "int", "fill the fields from this connection of connection list"},
	{"program", "", "string", "the program, by its full path such as /usr/bin/curl, or kernel"},
	{"via", "", "string", "the program that acts through another program, by its full path, or kernel"},
	{"children", "", "bool", "include the programs the program starts"},
	{"identity", "", "string", "the build of the program: sha256: and the 64 hex digits of its file, or signer: and a name, which no program has on Linux"},
	{"signed", "", "bool", "only programs with a valid signature"},
	{"owner", "", "word", "me, system or anyone"},
	{"account", "", "string", "one user account of this computer: its login name or its user id"},
	{"direction", "", "word", "outgoing, incoming or any"},
	{"host", "", "string", "a host name, a domain or a pattern"},
	{"ip", "", "string", "an address or a range"},
	{"net", "", "word", "local network, broadcast, multicast or Bonjour"},
	{"match", "", "word", "how the host is matched: exact, glob or regex"},
	{"port", "", "string", "a port or a range of ports"},
	{"protocol", "", "word", "tcp, udp, icmp, a number or any"},
	{"action", "", "word", "allow, deny, ask, hide or notify"},
	{"scope", "", "word", "program, domain, host or port"},
	{"denied", "", "bool", "only the connections that were denied; counted per program and server unless --group or --follow says otherwise"},
	{"focus", "", "string", "only this program or host"},
	{"hide-self", "", "bool", "leave out Zoyya's own connections"},
	{"usage", "", "bool", "show how often each rule matched"},
	{"available", "", "bool", "show the lists that ship with Zoyya"},
	{"keep-data", "", "bool", "keep the rules, history and settings"},
	{"debug", "", "string", "a category of detailed log lines"},
	{"format", "", "word", "zoyya, lsrules, lulu or opensnitch"},
	{"allow", "", "list", "the hosts the command may reach"},
	{"who", "", "word", "who made it: person, agent, management, break-glass, daemon or file"},
	{"enrol", "", "string", "an enrol file from the admin: the policy place and the admin public keys"},
	{"policy", "", "string", "where the signed policy is: a file in the machine's policy folder or an https URL"},
	{"admin-key", "", "list", "the admin public key files (.pub) to pin, at least two; a private key is refused"},
	{"ownership", "", "word", "who owns the device: company (default) or personal"},
}

func flagByName(name string) (Flag, bool) {
	for _, f := range flagDefs {
		if f.Name == name {
			return f, true
		}
	}
	return Flag{}, false
}

func flagByShort(s string) (Flag, bool) {
	for _, f := range flagDefs {
		if f.Short == s {
			return f, true
		}
	}
	return Flag{}, false
}
