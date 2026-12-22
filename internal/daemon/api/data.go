package api

import "github.com/sgnd/zoyya/internal/config"

// The data of the answers, as the command line reads them and `-o json`
// prints them. Every key is snake_case. Inside one API version a field is
// only added, never renamed, retyped or removed.

// StatusData is the answer of `status`: the daemon runs, who it takes the
// caller for, and what is in force.
type StatusData struct {
	Service string     `json:"service"` // "running"
	Version string     `json:"version"`
	API     int        `json:"api"`
	Caller  CallerData `json:"caller"`
	// Mode is the mode in force; empty when no config store is loaded.
	Mode string `json:"mode,omitempty"`
	// FailAction is what the sensor does when zoyyad does not answer in this
	// mode: "open" lets unknown connections pass, "closed" blocks them.
	FailAction string `json:"fail_action,omitempty"`
	Profile    string `json:"profile,omitempty"`
	// RuleCount is the number of rules in force, local and managed.
	RuleCount  int    `json:"rule_count"`
	Generation uint64 `json:"generation"`
	// Files says what the store made of each config file. A file with held
	// parts names the command that applies them in Import.
	Files []config.FileState `json:"files,omitempty"`
	// Log is the record of changes; nil when no log is wired.
	Log *LogData `json:"log,omitempty"`
}

// CallerData is who the daemon takes the caller for.
type CallerData struct {
	Account string `json:"account"` // "admin" or "user"
	UID     uint32 `json:"uid"`
	Kind    string `json:"kind"` // "person", "agent", "script" or "unknown"
	Agent   string `json:"agent,omitempty"`
}

// LogData is what `status` says of the log.
type LogData struct {
	State   string `json:"state"`             // "open", "invalid" (the chain does not check) or "failed"
	Problem string `json:"problem,omitempty"` // why it is not open
	// LastRow is the last row of the audit of an open log. It names no
	// command and no argument: `status` is visible to every account.
	LastRow *Row `json:"last_row,omitempty"`
}

// Row is the last row of the audit as `status` shows it.
type Row struct {
	Seq     int64  `json:"seq"`
	At      string `json:"at"`
	Outcome string `json:"outcome"` // "ok", "pending", "failed" or an error code
}

// ConfigGetData is the answer of `config get`.
type ConfigGetData struct {
	Key string `json:"key"`
	// Value is text, or a list of names for dns.except.
	Value any `json:"value"`
	// Set is true when a file sets the key; false means the default.
	Set    bool `json:"set"`
	Locked bool `json:"locked,omitempty"`
}

// ConfigSetData is the answer of `config set`, also of a dry run.
type ConfigSetData struct {
	Key      string `json:"key"`
	OldValue any    `json:"old_value"`
	Value    any    `json:"value"`
	// Changed is false when the value was in force already: nothing was
	// written and nothing was recorded.
	Changed bool `json:"changed"`
	DryRun  bool `json:"dry_run,omitempty"`
}

// ServiceData is the answer of `service stop` and `service uninstall`, also
// of a dry run: a person confirmed the call and zoyyad recorded it. After
// `service stop` zoyyad stops itself; after `service uninstall` the command
// line removes the service and, without KeepData, the data.
type ServiceData struct {
	Action   string `json:"action"` // "stop" or "uninstall"
	KeepData bool   `json:"keep_data"`
	DryRun   bool   `json:"dry_run,omitempty"`
}

// The status of one check of `doctor`.
const (
	CheckOK           = "ok"
	CheckFail         = "fail"
	CheckNotInstalled = "not_installed" // a part that comes later: not a fault
)

// Check is one test of the installation.
type Check struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	// Fix says how to put a failed check right; empty when it passed.
	Fix string `json:"fix,omitempty"`
}

// DoctorData is the answer of `doctor`.
type DoctorData struct {
	// Healthy is true when no check failed. A part that is not installed
	// yet is not a fault.
	Healthy bool    `json:"healthy"`
	Checks  []Check `json:"checks"`
}

// Healthy reports whether no check in checks failed.
func Healthy(checks []Check) bool {
	for _, c := range checks {
		if c.Status == CheckFail {
			return false
		}
	}
	return true
}
