package api

import (
	"encoding/json"
	"time"

	"github.com/sgnd/zoyya/internal/config"
)

// The data of the answers, as the command line reads them and `-o json`
// prints them. Every key is snake_case. Inside one API version a field is
// only added, never renamed, retyped or removed.

// StatusData is the answer of `status`: the daemon runs, who it takes the
// caller for, and what is in force.
type StatusData struct {
	Service string     `json:"service"` // "running", or "degraded" while the sensor's queue line fails
	Version string     `json:"version"`
	API     int        `json:"api"`
	Caller  CallerData `json:"caller"`
	// Mode is the mode in force; empty when no config store is loaded.
	Mode string `json:"mode,omitempty"`
	// ModeSet is the mode the config files name when it is not the one in
	// force: a mode not built yet, which the sensor does not apply.
	ModeSet string `json:"mode_set,omitempty"`
	// FailAction is what the sensor does when zoyyad does not answer in this
	// mode: "open" lets unknown connections pass, "closed" blocks them.
	FailAction string `json:"fail_action,omitempty"`
	// Waits is set while block-all waits for its confirmation; FailAction
	// is then the one of the mode that comes back.
	Waits   *ModeWait `json:"waits,omitempty"`
	Profile string    `json:"profile,omitempty"`
	// NotInForce names the settings the files set that this release does
	// not apply: a mode or a key that is Coming soon.
	NotInForce []string `json:"not_in_force,omitempty"`
	// RuleCount is the number of rules in force, local and managed.
	RuleCount  int    `json:"rule_count"`
	Generation uint64 `json:"generation"`
	// Files says what the store made of each config file. A file with held
	// parts names the command that applies them in Import.
	Files []config.FileState `json:"files,omitempty"`
	// Log is the record of changes; nil when no log is wired.
	Log *LogData `json:"log,omitempty"`
	// Names says whether host names may be missing after a DNS loss; nil
	// when the sensor gives no host names.
	Names *NamesData `json:"names,omitempty"`
	// Person is the person check of this machine.
	Person *PersonData `json:"person,omitempty"`
}

// ModeWait is a block-all that waits for its confirmation: the mode that
// comes back, and when, unless `config set mode block-all` runs again
// before.
type ModeWait struct {
	To string    `json:"to"`
	At time.Time `json:"at"`
}

// PersonData is what `status` says of the person check: its kind, what it
// stops and what it cannot stop on this machine.
type PersonData struct {
	Kind       string `json:"kind"` // "polkit", "terminal" or "none"
	Stops      string `json:"stops"`
	CannotStop string `json:"cannot_stop"`
	Problem    string `json:"problem,omitempty"` // why a stronger check is not used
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
	// NotInForce is true when the value is stored and this release does not
	// apply it: Coming soon.
	NotInForce bool `json:"not_in_force,omitempty"`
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
	// Waits is set when the change turned block-all on: it waits for its
	// confirmation, the same set again.
	Waits *ModeWait `json:"waits,omitempty"`
	// Strict is set when the change turns silent-deny or block-all on, or
	// confirms block-all: what the mode cuts and what stays.
	Strict *StrictData `json:"strict,omitempty"`
}

// StrictData says what a change into silent-deny or block-all cuts and what
// stays, how the caller's own session reaches this machine, and what to
// look out for.
type StrictData struct {
	Cuts     []string    `json:"cuts"`
	Stays    []string    `json:"stays"`
	Session  SessionData `json:"session"`
	Warnings []string    `json:"warnings"`
}

// SessionData is how the session of the caller reaches this machine.
type SessionData struct {
	// Way is local (a console or a terminal of this machine), network (over
	// SSH on an interface no tunnel holds), tunnel (over a tunnel this
	// machine keeps by its own outgoing connections) or unknown.
	Way string `json:"way"`
	// From is the far end of the session's connection.
	From      string `json:"from,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Tunnel is wireguard, tun or relay.
	Tunnel string `json:"tunnel,omitempty"`
	// Program keeps the tunnel; empty for the kernel's WireGuard.
	Program string `json:"program,omitempty"`
	// Peers are where the tunnel's own outgoing connections go, as
	// address:port/protocol.
	Peers []string `json:"peers,omitempty"`
	// PeersUnread: the tunnel has connections whose far end could not be
	// read, such as UDP sent without a fixed peer.
	PeersUnread bool `json:"peers_unread,omitempty"`
	// Kept: in silent-deny an allow rule lets each peer through.
	Kept bool `json:"kept,omitempty"`
	// Why says what could not be read, for unknown.
	Why string `json:"why,omitempty"`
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

// ManagementArgs are the arguments of `service management add`: the text of
// an enrol file, or a policy place and the texts of the admin public keys.
// The command line reads the files; zoyyad reads no file a caller names.
type ManagementArgs struct {
	Enrol     string   `json:"enrol,omitempty"`
	Policy    string   `json:"policy,omitempty"`
	AdminKeys []string `json:"admin_keys,omitempty"`
	Ownership string   `json:"ownership,omitempty"`
}

// ManagementData is the answer of the `service management` commands. Times
// are RFC 3339 in UTC, "" when there is none.
type ManagementData struct {
	Action          string   `json:"action,omitempty"` // add, remove, update; "" for a read
	Managed         bool     `json:"managed"`
	Admin           string   `json:"admin,omitempty"` // who manages the device, from the policy
	Place           string   `json:"place,omitempty"` // where a new policy comes from
	Ownership       string   `json:"ownership,omitempty"`
	PolicyID        string   `json:"policy_id,omitempty"`
	Version         int64    `json:"version,omitempty"`
	IssuedAt        string   `json:"issued_at,omitempty"`
	MaxAge          string   `json:"max_age,omitempty"`           // policy-max-age; "" no limit
	Keys            []string `json:"keys,omitempty"`              // fingerprints of the pinned admin keys
	DeviceKey       string   `json:"device_key,omitempty"`        // fingerprint of this device's own key; "" none yet
	DeviceKeyPublic string   `json:"device_key_public,omitempty"` // its public text, for a verifier
	LinkedAt        string   `json:"linked_at,omitempty"`
	Fetched         string   `json:"fetched,omitempty"`   // the last fetch
	Good            string   `json:"good,omitempty"`      // the last fetch that gave a policy that checks
	Result          string   `json:"result,omitempty"`    // what the last fetch did
	NextPull        string   `json:"next_pull,omitempty"` // when zoyyad pulls next
	Stale           bool     `json:"stale"`               // no good fetch within StaleAfter
	Expired         bool     `json:"expired"`             // the held policy is past its policy-max-age
	Mode            string   `json:"mode,omitempty"`      // the managed mode; "" none
	Rules           int      `json:"rules"`               // managed rules
	Settings        []string `json:"settings,omitempty"`  // managed setting keys: locked for the person
	Reported        string   `json:"reported,omitempty"`  // what leaves the device for the admin
	Stopped         string   `json:"stopped,omitempty"`   // what happens to the rules while zoyyad is stopped
	Limit           string   `json:"limit,omitempty"`     // the honest limit, word for word
	Release         string   `json:"release,omitempty"`   // what this release does not do yet on this system
	Changed         bool     `json:"changed,omitempty"`   // update: a newer policy is held
	DryRun          bool     `json:"dry_run,omitempty"`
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

// ConnectionListArgs are the arguments of `connection list`.
type ConnectionListArgs struct {
	Since string `json:"since,omitempty"` // RFC 3339; "": from the first row
	Until string `json:"until,omitempty"` // RFC 3339; "": to the last row
	// Direction is "out", "in", or "" for both.
	Direction string `json:"direction,omitempty"`
	Find      string `json:"find,omitempty"`  // text in the program, the host or the address
	Focus     string `json:"focus,omitempty"` // one program, domain, host or address
	HideSelf  bool   `json:"hide_self,omitempty"`
	// Denied keeps the connections that were held back: verdict deny or ask.
	Denied bool `json:"denied,omitempty"`
	// Group is "program", "domain", "server", "country" or "program-server":
	// the answer counts the rows per group instead of listing them.
	Group string `json:"group,omitempty"`
	// Follow asks for the rows above After, the oldest first. Without it the
	// answer holds the newest rows below Before (0: from the newest).
	Follow bool  `json:"follow,omitempty"`
	Before int64 `json:"before,omitempty"`
	After  int64 `json:"after,omitempty"`
	Offset int   `json:"offset,omitempty"` // the groups to skip
	// Limit is the most rows or groups of the answer, 1 to 10,000; 0 means
	// 10,000. An answer also stops at about 4 MiB, and says More.
	Limit int `json:"limit,omitempty"`
}

// TrafficListArgs are the arguments of `connection traffic list`.
type TrafficListArgs struct {
	Since string `json:"since,omitempty"` // RFC 3339; "": from the first row
	Until string `json:"until,omitempty"` // RFC 3339; "": to the last row
	// Group is "program": the answer sums the range per program instead of
	// per time unit.
	Group  string `json:"group,omitempty"`
	Offset int    `json:"offset,omitempty"` // the rows to skip
	// Limit is the most rows of the answer, 1 to 10,000; 0 means 10,000.
	Limit int `json:"limit,omitempty"`
}

// TrafficListData is the answer of `connection traffic list`: one page of
// the bytes per time unit, the oldest first, or per program, the most
// bytes first.
type TrafficListData struct {
	Accounts string `json:"accounts"` // AccountsAll or AccountsOwn
	// Unit is the time unit the bytes were counted in: "minute" for a
	// range in the last 3 hours, "hour" in the last week, "day" before.
	Unit  string       `json:"unit"`
	Group string       `json:"group,omitempty"`
	Rows  []TrafficRow `json:"rows"`
	More  bool         `json:"more"` // rows past this page match too: go on past them (Offset)
}

// TrafficRow is the bytes of one time unit, or of one program over the
// range. Bytes are counted from the IP header on.
type TrafficRow struct {
	At        string `json:"at,omitempty"`      // the start of the unit, UTC, RFC 3339; without a group
	Program   string `json:"program,omitempty"` // with the group program
	UpBytes   int64  `json:"up_bytes"`          // sent
	DownBytes int64  `json:"down_bytes"`        // received
}

// The accounts whose connections an answer holds.
const (
	AccountsAll = "all"
	AccountsOwn = "own" // the caller's own account only
)

// ConnectionListData is the answer of `connection list`: one page of rows,
// or of groups.
type ConnectionListData struct {
	Accounts string `json:"accounts"` // AccountsAll or AccountsOwn
	// Connections are the rows in the order zoyyad recorded them, the oldest
	// first; empty when the answer counts groups.
	Connections []ConnectionRow `json:"connections"`
	Group       string          `json:"group,omitempty"`
	// Groups are the counts, the largest first.
	Groups []ConnectionGroup `json:"groups,omitempty"`
	// More says that rows or groups past this page match too: go on below
	// the first row (Before), above the last row (Follow), or past the
	// groups (Offset).
	More bool `json:"more"`
	// Last is the highest row id in the log when it was read. With More
	// false a follower goes on from it, so it sees only rows written after.
	Last int64 `json:"last"`
}

// ConnectionRow is one connection.
type ConnectionRow struct {
	ID      int64  `json:"id"`
	SeenAt  string `json:"seen_at"` // UTC, RFC 3339
	Account string `json:"account"` // the user id
	// Program is the text of the log: a proven path, "not on the host: "
	// and the path shown, or "unknown" with the cause and the name the
	// process gave itself. Proof and Reason say the same as words.
	Program string   `json:"program"`
	Proof   string   `json:"proof"`            // proven, not_on_host or unknown
	Reason  string   `json:"reason,omitempty"` // why it is unknown
	SHA256  string   `json:"sha256"`           // "": the file is not hashed (yet)
	Parents []string `json:"parents"`          // the nearest first; "unknown" ends a chain that is not whole
	// Direction is "out" or "in".
	Direction string `json:"direction"`
	Host      string `json:"host"`
	// HostSource is where the host came from: "dns" (confirmed by zoyyad's
	// own lookup), "unconfirmed" (a DNS answer only), "flow", or "unknown"
	// when there is no host.
	HostSource string `json:"host_source"`
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Verdict    string `json:"verdict"`
	DecidedBy  string `json:"decided_by"`
	// RuleOrigin and RuleNumber name the rule that decided, by its place
	// in its file when the row was written; empty and 0 when no rule did.
	RuleOrigin string `json:"rule_origin,omitempty"`
	RuleNumber int    `json:"rule_number,omitempty"`
	Mode       string `json:"mode"`
	// AddressCheck: every connect of the row was a UDP connect whose socket
	// closed with nothing sent, as glibc does to sort the addresses of a
	// name before it connects. Left out when that is not proven: byte
	// counting off, the counts full, or a socket open for about 30 s.
	AddressCheck bool `json:"address_check,omitempty"`
}

// ConnectionGroup counts the rows of one program, domain or server.
type ConnectionGroup struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
	// FirstSeenAt and LastSeenAt are the times of its first and last row.
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
	// LastVerdict and LastDecidedBy are the verdict and decided_by of its
	// last row: the one seen last, the higher id on a tie.
	LastVerdict   string `json:"last_verdict"`
	LastDecidedBy string `json:"last_decided_by"`
	// Program and Server are the two parts of Key, and LastID the number of
	// the last row for `connection show`; only the grouping program-server
	// has them.
	Program string `json:"program,omitempty"`
	Server  string `json:"server,omitempty"`
	LastID  int64  `json:"last_id,omitempty"`
}

// ConnectionShowArgs are the arguments of `connection show`: the id of a
// connection, or a program by its path or by the last part of it.
type ConnectionShowArgs struct {
	Name string `json:"name"`
}

// ConnectionShowData is the answer of `connection show`.
type ConnectionShowData struct {
	Accounts string `json:"accounts"` // AccountsAll or AccountsOwn
	// Connection is the row asked for by its id; nil when a program was.
	Connection *ConnectionRow `json:"connection,omitempty"`
	Program    ProgramData    `json:"program"`
}

// ProgramData is what the log holds of one program, over the rows the
// caller may read.
type ProgramData struct {
	Program string `json:"program"` // the text of the log
	Proof   string `json:"proof"`
	Reason  string `json:"reason,omitempty"`
	// Name is the proven path, the path shown, or the name the process gave
	// itself.
	Name        string `json:"name"`
	Connections int64  `json:"connections"`
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
	Accounts    int64  `json:"accounts"` // how many accounts its rows are of
	// ServerCount is how many servers, ports and protocols it reached;
	// Servers lists those with the most rows, at most 20.
	ServerCount int64          `json:"server_count"`
	Servers     []ServerData   `json:"servers"`
	Hashes      []HashData     `json:"hashes"` // the most rows first
	Newest      *ConnectionRow `json:"newest"` // its newest row
}

// ServerData counts one program's rows to one server, port and protocol.
type ServerData struct {
	Host       string `json:"host"`
	IP         string `json:"ip"` // for rows with no host
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Count      int64  `json:"count"`
	LastSeenAt string `json:"last_seen_at"`
}

// HashData counts one program's rows with one hash of its file.
type HashData struct {
	SHA256 string `json:"sha256"` // "": rows from before the file was hashed
	Count  int64  `json:"count"`
}

// AuditListArgs are the arguments of `audit list`.
type AuditListArgs struct {
	// Who keeps the rows of one kind of author: person, agent, management,
	// break-glass, daemon or file; "": every author.
	Who   string `json:"who,omitempty"`
	Since string `json:"since,omitempty"` // RFC 3339; "": from the first row
	Until string `json:"until,omitempty"` // RFC 3339; "": to the last row
	// Before keeps the rows below this row number, for the next page; 0:
	// from the newest.
	Before int64 `json:"before,omitempty"`
	// Limit is the most rows of the answer, 1 to 10,000; 0 means 100. An
	// answer also stops at about 4 MiB, and says More.
	Limit int `json:"limit,omitempty"`
}

// AuditListData is the answer of `audit list`: one page of rows, the
// newest first.
type AuditListData struct {
	Accounts string     `json:"accounts"` // AccountsAll or AccountsOwn
	Entries  []AuditRow `json:"entries"`
	// More says older rows match too: go on below the last row (Before).
	More bool `json:"more"`
}

// AuditRow is one row of the audit: a change, its outcome, a refusal, an
// answer of the person check, or an event of zoyyad. The store escapes and
// bounds every text in it.
type AuditRow struct {
	Seq int64  `json:"seq"`
	At  string `json:"at"` // UTC, RFC 3339
	// Ref is the row this one gives the outcome of; 0 for none.
	Ref       int64  `json:"ref,omitempty"`
	Who       string `json:"who"`
	Account   string `json:"account"` // the user id
	PID       int32  `json:"pid"`
	Program   string `json:"program"`
	AgentName string `json:"agent_name,omitempty"`
	Command   string `json:"command"`
	// Args are the arguments as one JSON object of names and texts; a
	// secret is kept as the first 8 hex digits of its SHA-256.
	Args    json.RawMessage `json:"args"`
	DryRun  bool            `json:"dry_run"`
	Outcome string          `json:"outcome"` // "ok", "pending", "failed", "interrupted" or an error code
	// StateBefore and StateAfter are hashes of the files before and after.
	StateBefore string `json:"state_before,omitempty"`
	StateAfter  string `json:"state_after,omitempty"`
	Prev        string `json:"prev"` // the hash of the row before
	Hash        string `json:"hash"`
}

// AuditHead is one end of the chain: a row number and its hash.
type AuditHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// AuditCheckData is the answer of an `audit check` that found the chain
// whole: the rows it walked, from the last pruned row (row 0 when none
// was pruned) to the head.
type AuditCheckData struct {
	Rows int64     `json:"rows"`
	From AuditHead `json:"from"`
	Head AuditHead `json:"head"`
}

// NamesData is whether host names are complete: Complete is false while a
// DNS loss may have taken a name, and Message says for which addresses
// and until when.
type NamesData struct {
	Complete bool   `json:"complete"`
	Message  string `json:"message"`
}

// The limits zoyyad holds each account's calls to, which `zoyya schema`
// states so a caller can pace itself. A call past them is refused with
// SERVICE_DENIED and changes nothing.
const (
	RatePerSecond   = 20 // requests of one account a second, over time
	RateBurst       = 40 // requests of one account at once, on top of none before
	ConnsPerAccount = 8  // open connections of one account
)
