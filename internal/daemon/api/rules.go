package api

import "github.com/sgnd/zoyya/internal/rules"

// RuleData is one rule as the rule commands show it.
type RuleData struct {
	// Number is the position of the rule in its file, counted from 1. It
	// names a local rule in `rule show`, `rule edit` and `rule remove`, and
	// moves when a rule above it is removed.
	Number int    `json:"number"`
	Origin string `json:"origin"` // local or managed
	ID     string `json:"id,omitempty"`
	// Fields are the fields that differ from the default, as the flags of
	// `rule create` spell them.
	Fields []rules.Field `json:"fields"`
	// State is on, off (switched off), or ended (its end time passed).
	State string `json:"state"`
}

// RuleListArgs are the arguments of `rule list`.
type RuleListArgs struct {
	Kind string `json:"kind,omitempty"` // "" for every rule, or user
	Find string `json:"find,omitempty"`
}

// RuleListData is the answer of `rule list`: the rules in the order in
// which they win.
type RuleListData struct {
	Mode  string     `json:"mode"`
	Rules []RuleData `json:"rules"`
}

// RuleNameArgs name one rule: its number or its id.
type RuleNameArgs struct {
	Name string `json:"name"`
}

// RuleShowData is the answer of `rule show`.
type RuleShowData struct {
	Rule RuleData `json:"rule"`
	// Why says why the rule is on or off, in a few words.
	Why string `json:"why"`
	// Notes are what `rule check` says about this rule.
	Notes []rules.Note `json:"notes"`
}

// RuleChangeArgs are the arguments of `rule create` (Fields) and `rule
// edit` (Name and Fields; the field off switches the rule).
type RuleChangeArgs struct {
	Name   string            `json:"name,omitempty"`
	Fields map[string]string `json:"fields"`
}

// RuleRemoveArgs are the arguments of `rule remove`.
type RuleRemoveArgs struct {
	Names []string `json:"names"`
}

// RuleWriteData is the answer of `rule create`, `rule edit` and `rule
// remove`, also of a dry run.
type RuleWriteData struct {
	// Rules are the rules created or edited, as they are after the change,
	// or the rules removed, as they were.
	Rules []RuleData `json:"rules"`
	// Changed is false when the change would leave the rules as they are:
	// nothing was written and nothing was recorded.
	Changed bool `json:"changed"`
	DryRun  bool `json:"dry_run,omitempty"`
	// Undo is the command that puts the rules back as they were.
	Undo []string `json:"undo"`
}

// RuleNote is one line of `rule check`.
type RuleNote struct {
	Origin string `json:"origin"` // local, managed, or file for a file named on the command line
	rules.Note
}

// RuleCheckData is the answer of `rule check`.
type RuleCheckData struct {
	Rules int        `json:"rules"` // how many rules were checked
	Notes []RuleNote `json:"notes"`
}

// ImportArgs are the arguments of `import`: the rules the command line
// read from a file, each as the fields of `rule create`. zoyyad checks
// each again, as it checks `rule create`. With Held they hold nothing else.
type ImportArgs struct {
	Format string       `json:"format"` // the format the file was read as, for the audit row
	Rules  []ImportRule `json:"rules"`
	// Held names the config file whose held hand edit is applied instead:
	// rules.toml or config.toml. zoyyad reads that file itself.
	Held string `json:"held,omitempty"`
}

// ImportRule is one rule to import.
type ImportRule struct {
	Fields map[string]string `json:"fields"`
	Off    bool              `json:"off,omitempty"`
}

// ImportData is the answer of `import`, also of a dry run.
type ImportData struct {
	RuleWriteData
	// Same counts the rules left out because a local rule like each is there.
	Same int `json:"same"`
	// Held are the parts of a hand edit the import applied, as `config show`
	// named them while they were held.
	Held []string `json:"held,omitempty"`
	// NoUndo names what such an import changed that no command of Undo
	// brings back, each with the reason.
	NoUndo []string `json:"no_undo,omitempty"`
	// Strict and Waits are what `config set mode` answers, when the hand
	// edit set a strict mode, and while block-all waits for its confirmation.
	Strict *StrictData `json:"strict,omitempty"`
	Waits  *ModeWait   `json:"waits,omitempty"`
}
