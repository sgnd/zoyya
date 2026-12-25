package config

import (
	"slices"

	"github.com/sgnd/zoyya/internal/rules"
)

// Choice is one value a setting takes, with a plain line that says what it
// does.
type Choice struct {
	Value   string `json:"value"`
	Meaning string `json:"meaning"`
}

// KeyHelp is what `config set KEY` with no value prints: what the setting is
// for and the values it takes.
type KeyHelp struct {
	Key     string `json:"key"`
	About   string `json:"about"`
	Default string `json:"default"`
	// Enumerated is true when Choices are the literal values the key takes.
	// Otherwise the one choice describes the shape of a value.
	Enumerated bool     `json:"enumerated"`
	Choices    []Choice `json:"choices"`
}

// modeLater is the choice of a mode that is not built yet: what it will do,
// marked Coming soon.
func modeLater(m rules.Mode, meaning string) Choice {
	return Choice{string(m), meaning + " (Coming soon; until then every connection passes)"}
}

func onOff(on, off string) []Choice {
	return []Choice{{"on", on}, {"off", off}}
}

// later marks the help of a key that is not built: what it will do, Coming
// soon.
func later(about string) string { return about + " (Coming soon: not in force yet)" }

// help is the text of every key, in the order of the spec's table: mode
// first, then the keys of config.toml.
var help = []KeyHelp{
	{Key: "mode", About: "What zoyya does with a connection that no rule decides", Default: "silent-allow", Enumerated: true,
		Choices: []Choice{
			{"silent-allow", "let it pass and log it"},
			{"silent-deny", "block it and log it; while zoyyad is gone only DNS and localhost pass (allow-dns, allow-localhost)"},
			modeLater(rules.ModeAsk, "hold it and ask you"),
			{"block-all", "block everything but DNS and localhost (allow-dns, allow-localhost); goes back to the mode before " +
				"after 60 seconds unless you set block-all again to confirm"},
		}},
	{Key: "profile", About: "The rule set that is active", Default: "default",
		Choices: []Choice{{"NAME", "the name of a profile: letters, digits, hyphens, underscores and dots"}}},
	{Key: "ask-scope", About: later("What an answer to a question covers"), Default: "domain", Enumerated: true,
		Choices: []Choice{
			{"program", "every connection of the program"},
			{"domain", "the program and the domain"},
			{"host", "the program and the host"},
			{"port", "the program, the host and the port"},
		}},
	{Key: "allow-platform", About: later("Let programs signed by the platform vendor connect"), Default: "off", Enumerated: true,
		Choices: onOff("they connect without a rule", "they need a rule like any other program")},
	{Key: "allow-installed", About: later("Let programs that were installed at setup connect"), Default: "off", Enumerated: true,
		Choices: onOff("they connect without a rule", "they need a rule like any other program")},
	{Key: "allow-dns", About: "Let name lookups to this computer's resolvers through, in every mode and while zoyyad is gone", Default: "on", Enumerated: true,
		Choices: onOff("lookups pass", "lookups follow the rules, and block-all blocks them")},
	{Key: "allow-localhost", About: "Let connections to this computer itself through, in every mode and while zoyyad is gone", Default: "on", Enumerated: true,
		Choices: onOff("they pass", "they follow the rules, and block-all blocks them")},
	{Key: "allow-simulators", About: later("Let simulator programs connect (macOS)"), Default: "off", Enumerated: true,
		Choices: onOff("they connect without a rule", "they need a rule like any other program")},
	{Key: "make-rules", About: later("Let a silent mode also write the rules it applies"), Default: "off", Enumerated: true,
		Choices: onOff("each silent decision becomes a rule", "a silent decision writes no rule")},
	{Key: "unknown-network", About: later("What to do on a network zoyya has not seen"), Default: "nothing", Enumerated: true,
		Choices: []Choice{
			{"ask", "ask which profile to use"},
			{"default", "use the default profile"},
			{"nothing", "change nothing"},
		}},
	{Key: "show-other-users", About: "Show the connections of other accounts", Default: "off", Enumerated: true,
		Choices: onOff("a person or script of any account sees every account's connections; an AI agent sees its own", "an account sees its own connections")},
	{Key: "agent-read", About: "Let an AI agent read the connection list", Default: "on", Enumerated: true,
		Choices: onOff("an agent may read it, its own account's unless it runs as root", "an agent may not read it")},
	{Key: "retention", About: "How long zoyya keeps the connection log", Default: "30d",
		Choices: []Choice{{"SPAN", "a span such as 30d, up to 366d"}}},
	{Key: "dns.resolver", About: later("The encrypted DNS resolver"), Default: "off",
		Choices: []Choice{{"RESOLVER", "the address of a resolver, or off"}}},
	{Key: "dns.fallback", About: later("The resolver to use when the first one fails"), Default: "off",
		Choices: []Choice{{"RESOLVER", "the address of a resolver, or off"}}},
	{Key: "dns.except", About: later("Names that keep the system resolver"), Default: "",
		Choices: []Choice{{"NAMES", "host names separated by commas; an empty value clears the list"}}},
}

// Help returns the help of one key, mode included.
func Help(key string) (KeyHelp, bool) {
	for _, h := range help {
		if h.Key == key {
			h.Choices = slices.Clone(h.Choices)
			return h, true
		}
	}
	return KeyHelp{}, false
}

// HelpKeys returns every key that has help: mode, then the keys of config.toml.
func HelpKeys() []string {
	names := make([]string, len(help))
	for i, h := range help {
		names[i] = h.Key
	}
	return names
}
