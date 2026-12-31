package out

// Code is an error code: a stable string an agent can branch on. Every code
// has one meaning and one exit code, and the catalog below is the only place
// that says which.
type Code string

// The codes. A new code is <SUBJECT>_<OUTCOME>; the outcome word fixes the
// exit code (see codes_test.go).
const (
	// Exit 1: a local failure.
	Cancelled   Code = "CANCELLED"
	NotBuilt    Code = "NOT_BUILT"    // the command is in the table and has no code behind it yet
	TierMissing Code = "TIER_MISSING" // no tier check can run: no tier row, or above read tier with nothing that enforces the tier yet

	// Exit 2: usage, invalid, unsupported.
	CodeUsage               Code = "USAGE"
	RuleInvalid             Code = "RULE_INVALID"
	ListInvalid             Code = "LIST_INVALID"
	ProgramInvalid          Code = "PROGRAM_INVALID" // several programs match; the hint lists them
	PlatformUnsupported     Code = "PLATFORM_UNSUPPORTED"
	NotificationUnsupported Code = "NOTIFICATION_UNSUPPORTED"
	ConfigInvalid           Code = "CONFIG_INVALID"  // a config file failed its checks; the last good content stays in force
	ManagedInvalid          Code = "MANAGED_INVALID" // a managed policy does not parse, its signature does not check, or a key is not pinned; the held policy stays
	AuditInvalid            Code = "AUDIT_INVALID"   // the record of changes does not check: a careless edit or a damaged disk; the chain has no key, so rows written with correct hashes are not found by it

	// Exit 3: not found, missing.
	RuleNotFound       Code = "RULE_NOT_FOUND"
	ProfileNotFound    Code = "PROFILE_NOT_FOUND"
	RequestNotFound    Code = "REQUEST_NOT_FOUND"
	ConnectionNotFound Code = "CONNECTION_NOT_FOUND"
	HostlistNotFound   Code = "HOSTLIST_NOT_FOUND"
	GroupNotFound      Code = "GROUP_NOT_FOUND"
	SensorMissing      Code = "SENSOR_MISSING"
	ServiceMissing     Code = "SERVICE_MISSING" // the service is not installed on this system

	// Exit 4: auth, unreachable, tls.
	ServiceUnreachable Code = "SERVICE_UNREACHABLE" // the daemon does not answer
	ListUnreachable    Code = "LIST_UNREACHABLE"
	// ManagedUnreachable: the place of the managed policy did not answer
	// or gave no file; the held policy stays.
	ManagedUnreachable Code = "MANAGED_UNREACHABLE"

	// Exit 5: denied, failed.
	ServiceDenied Code = "SERVICE_DENIED"
	ListFailed    Code = "LIST_FAILED"
	LogFailed     Code = "LOG_FAILED" // the log cannot be written, so a change that needs an audit row is refused
	// LockoutDenied: a strict mode would cut the tunnel the caller's own
	// session comes in over; the hint names the allow rule or the way.
	LockoutDenied Code = "LOCKOUT_DENIED"
	SkillFailed   Code = "SKILL_FAILED" // the agent skill cannot be read, written or removed in the home folder

	// Exit 6: an approval is needed.
	AdminRequired   Code = "ADMIN_REQUIRED"
	NeedsPerson     Code = "NEEDS_PERSON"
	ProtectedTarget Code = "PROTECTED_TARGET"
	PolicyBlocked   Code = "POLICY_BLOCKED"
	SafetySetting   Code = "SAFETY_SETTING"
	ConfirmRequired Code = "CONFIRM_REQUIRED"
	// ManagedLocked: the signed policy holds what the change would alter, or
	// the device is already managed.
	ManagedLocked Code = "MANAGED_LOCKED"

	// Exit 7: timeout.
	ServiceTimeout  Code = "SERVICE_TIMEOUT"
	RollbackTimeout Code = "ROLLBACK_TIMEOUT" // block-all was not confirmed in 60 seconds

	// Exit 8: conflict.
	RuleExists    Code = "RULE_EXISTS"
	ProfileExists Code = "PROFILE_EXISTS"
	RuleInUse     Code = "RULE_IN_USE"
	RuleChanged   Code = "RULE_CHANGED"
	// ManagedOutdated: a managed policy's version is not higher than the held
	// one, or it was issued before the time floor; the held policy stays.
	ManagedOutdated Code = "MANAGED_OUTDATED"
	// SkillExists: a file zoyya did not write, or one changed since, is where
	// the agent skill goes; it stays as it is.
	SkillExists Code = "SKILL_EXISTS"
)

// CodeInfo is one row of the catalog.
type CodeInfo struct {
	Code Code
	Exit int
}

var catalog = []CodeInfo{
	{Cancelled, ExitError}, {NotBuilt, ExitError}, {TierMissing, ExitError},

	{CodeUsage, ExitUsage}, {RuleInvalid, ExitUsage}, {ListInvalid, ExitUsage},
	{ProgramInvalid, ExitUsage}, {PlatformUnsupported, ExitUsage}, {NotificationUnsupported, ExitUsage},
	{ConfigInvalid, ExitUsage}, {AuditInvalid, ExitUsage}, {ManagedInvalid, ExitUsage},

	{RuleNotFound, ExitNotFound}, {ProfileNotFound, ExitNotFound}, {RequestNotFound, ExitNotFound},
	{ConnectionNotFound, ExitNotFound}, {HostlistNotFound, ExitNotFound}, {GroupNotFound, ExitNotFound},
	{SensorMissing, ExitNotFound}, {ServiceMissing, ExitNotFound},

	{ServiceUnreachable, ExitUnreachable}, {ListUnreachable, ExitUnreachable}, {ManagedUnreachable, ExitUnreachable},

	{ServiceDenied, ExitDenied}, {ListFailed, ExitDenied}, {LogFailed, ExitDenied}, {LockoutDenied, ExitDenied},
	{SkillFailed, ExitDenied},

	{AdminRequired, ExitApproval}, {NeedsPerson, ExitApproval}, {ProtectedTarget, ExitApproval},
	{PolicyBlocked, ExitApproval}, {SafetySetting, ExitApproval}, {ConfirmRequired, ExitApproval},
	{ManagedLocked, ExitApproval},

	{ServiceTimeout, ExitTimeout}, {RollbackTimeout, ExitTimeout},

	{RuleExists, ExitConflict}, {ProfileExists, ExitConflict}, {RuleInUse, ExitConflict}, {RuleChanged, ExitConflict},
	{ManagedOutdated, ExitConflict}, {SkillExists, ExitConflict},
}

var exitOf = func() map[Code]int {
	m := make(map[Code]int, len(catalog))
	for _, ci := range catalog {
		m[ci.Code] = ci.Exit
	}
	return m
}()

// Catalog returns every error code with its exit code.
func Catalog() []CodeInfo { return append([]CodeInfo(nil), catalog...) }

// ExitFor returns the exit code of a code, or ExitError for a code that is
// not in the catalog.
func ExitFor(c Code) int {
	if n, ok := exitOf[c]; ok {
		return n
	}
	return ExitError
}
