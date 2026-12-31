package cli

import (
	"fmt"
	"strings"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/tier"
)

// Result is what a command that ran returns: Data for the envelope, Text for
// a person.
type Result struct {
	Data any
	Text string
	// WouldNeed and Warnings go to meta of the envelope: on a dry run every
	// approval the real run needs, and what went wrong beside the result.
	WouldNeed []string
	Warnings  []string
}

// call is what a handler gets: the command, the values the scan read for it,
// and the version.
type call struct {
	leaf    Leaf
	in      input
	version string
	env     Env
	format  string // from -o; empty when not given
	// built are the commands with code behind them, for the schema: it is
	// one of them, so it cannot read the map handlers itself.
	built map[tier.Key]handler
}

type handler func(c call) (Result, *out.Error)

// handlers are the commands that are built. Every other leaf answers
// NOT_BUILT until its row lands, and a person-only one answers NEEDS_PERSON
// before that to a caller that is or may be an AI agent (see personStop).
var handlers = map[tier.Key]handler{
	{Verb: "version"}: runVersion,
	{Verb: "schema"}:  runSchema,
	{Verb: "status"}:  runStatus,
	{Verb: "doctor"}:  runDoctor,

	{Scope: "config", Verb: "show"}: runConfigShow,
	{Scope: "config", Verb: "get"}:  runConfigGet,
	{Scope: "config", Verb: "set"}:  runConfigSet,

	{Scope: "service", Verb: "install"}:   runServiceInstall,
	{Scope: "service", Verb: "uninstall"}: runServiceUninstall,
	{Scope: "service", Verb: "start"}:     runServiceStart,
	{Scope: "service", Verb: "stop"}:      runServiceStop,
	{Scope: "service", Verb: "read"}:      runServiceRead,

	{Scope: "service", Area: "management", Verb: "add"}:    runManagementAdd,
	{Scope: "service", Area: "management", Verb: "remove"}: runManagementRemove,
	{Scope: "service", Area: "management", Verb: "show"}:   runManagementShow,
	{Scope: "service", Area: "management", Verb: "status"}: runManagementStatus,
	{Scope: "service", Area: "management", Verb: "update"}: runManagementUpdate,
	{Scope: "service", Area: "management", Verb: "check"}:  runManagementCheck,

	{Scope: "connection", Verb: "list"}:                  runConnectionList,
	{Scope: "connection", Verb: "show"}:                  runConnectionShow,
	{Scope: "connection", Area: "traffic", Verb: "list"}: runConnectionTraffic,

	{Scope: "audit", Verb: "list"}:  runAuditList,
	{Scope: "audit", Verb: "check"}: runAuditCheck,

	{Scope: "rule", Verb: "create"}: runRuleCreate,
	{Scope: "rule", Verb: "edit"}:   runRuleEdit,
	{Scope: "rule", Verb: "remove"}: runRuleRemove,
	{Scope: "rule", Verb: "list"}:   runRuleList,
	{Scope: "rule", Verb: "show"}:   runRuleShow,
	{Scope: "rule", Verb: "check"}:  runRuleCheck,

	{Verb: "export"}: runExport,
	{Verb: "import"}: runImport,

	{Scope: "agent", Area: "skill", Verb: "install"}:   runSkillInstall,
	{Scope: "agent", Area: "skill", Verb: "uninstall"}: runSkillUninstall,
}

// daemonChecks are the commands above read tier whose handler only asks
// zoyyad, which checks the tier of each call itself: the command line does not
// run them past a tier it cannot check, because it sends everything to the
// daemon and the daemon decides. Each is change tier at the base.
var daemonChecks = map[tier.Key]bool{
	{Scope: "config", Verb: "set"}:                         true,
	{Scope: "service", Verb: "stop"}:                       true,
	{Scope: "service", Verb: "uninstall"}:                  true,
	{Scope: "service", Area: "management", Verb: "add"}:    true,
	{Scope: "service", Area: "management", Verb: "remove"}: true,
	{Scope: "service", Area: "management", Verb: "update"}: true,
	{Scope: "rule", Verb: "create"}:                        true,
	{Scope: "rule", Verb: "edit"}:                          true,
	{Scope: "rule", Verb: "remove"}:                        true,
	{Verb: "import"}:                                       true,
}

// systemChecks are the commands above read tier that run while zoyyad may
// not: they install and start it. Each is change tier with no case that
// needs more, so its one need is admin rights, and the system checks that
// itself: only root may write the files and units they write. A test pins
// that each stays so.
var systemChecks = map[tier.Key]bool{
	{Scope: "service", Verb: "install"}: true,
	{Scope: "service", Verb: "start"}:   true,
}

// ownFiles are the commands above read tier that change only files zoyya
// itself wrote in the home of whoever runs them. Each is change tier with no
// case that needs more and needs no admin rights, so an agent may run it and
// there is nothing to check. A test pins that each stays so.
var ownFiles = map[tier.Key]bool{
	{Scope: "agent", Area: "skill", Verb: "install"}:   true,
	{Scope: "agent", Area: "skill", Verb: "uninstall"}: true,
}

// personStop is the stop of a person-only leaf that is not built, or nil
// when the caller gets NOT_BUILT. It follows zoyyad's rule for a command that
// is built, so the answer an agent gets now is the one that stays:
//
//   - an agent is stopped, and told to leave it to the person;
//   - a caller zoyya could not place is stopped too. It may be an agent, or a
//     person (on Windows every caller without an agent's variable is one), so
//     the words hold for both;
//   - a person and a script are not: zoyyad offers both the person check.
func personStop(l Leaf, k caller.Kind) *out.Error {
	switch k {
	case caller.Agent:
		return out.Errf(out.NeedsPerson,
			"stop and tell the person: only they may run it, in their own terminal, once it is built; no flag lifts this stop",
			"%s is for a person only, and it is not built yet: Coming soon", l.Command())
	case caller.Unknown:
		return out.Errf(out.NeedsPerson,
			"nobody can run it yet; once it is built, a person runs it in their own terminal, and an AI agent leaves it to them",
			"%s is for a person only, zoyya could not rule out an AI agent as the caller, and it is not built yet: Coming soon", l.Command())
	}
	return nil
}

func notBuilt(c call) (Result, *out.Error) {
	return Result{}, out.Errf(out.NotBuilt,
		"run `zoyya schema` to see every command",
		"%s: Coming soon", c.leaf.Command())
}

func runVersion(c call) (Result, *out.Error) {
	return Result{Data: map[string]string{"version": c.version}, Text: "zoyya " + c.version + "\n"}, nil
}

type schemaConfirm struct {
	Tier string `json:"tier"`
	Flag string `json:"flag"`
	When string `json:"when"`
}

// schemaFlag is a flag as Komando's schema writes it, so one site generator
// reads both.
type schemaFlag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Usage     string `json:"usage"`
}

type schemaCommand struct {
	Path     string          `json:"path"`
	Usage    string          `json:"usage"`
	Short    string          `json:"short"`
	Long     string          `json:"long"`
	Example  string          `json:"example,omitempty"`
	Runnable bool            `json:"runnable"`
	Noun     string          `json:"noun,omitempty"`
	Area     string          `json:"area,omitempty"`
	Verb     string          `json:"verb"`
	Flags    []schemaFlag    `json:"flags"`
	Tier     string          `json:"tier"`
	Admin    bool            `json:"admin"`
	Release  string          `json:"release"`
	Confirm  []schemaConfirm `json:"confirm"`
}

type schemaErrorCode struct {
	Code string `json:"code"`
	Exit int    `json:"exit"`
}

// schemaExitCodes says what each exit status means. A test holds its keys
// to the Exit constants of internal/out.
var schemaExitCodes = map[string]string{
	"0": "success",
	"1": "a local failure, or a part that is not built yet",
	"2": "usage error, something invalid or unsupported",
	"3": "not found or missing",
	"4": "zoyyad does not answer, or a host list cannot be downloaded",
	"5": "denied or failed",
	"6": "needs a person's yes at the person check, or admin rights",
	"7": "timeout",
	"8": "conflict with what is there",
}

// schemaEnvelope describes each field of the one JSON object every command
// prints. A test holds its keys to the fields of out.Envelope and out.Meta.
var schemaEnvelope = map[string]string{
	"ok":               "true on success",
	"command":          "the command that ran",
	"data":             "the result of the command",
	"error":            "{code, message, hint} when ok is false",
	"meta":             "information about the run, not about its result",
	"meta.contract":    "the version of the output contract",
	"meta.version":     "the zoyya version that ran",
	"meta.duration_ms": "how long the command took, in milliseconds",
	"meta.warnings":    "what went wrong beside the result",
	"meta.truncated":   "a list stopped at --limit and more rows exist",
	"meta.would_need":  "on a dry run, every approval the real run needs",
}

func schemaFlags(names []string) []schemaFlag {
	fs := []schemaFlag{}
	for _, name := range names {
		f, _ := flagByName(name)
		fs = append(fs, schemaFlag{f.Name, f.Short, f.Type, f.usage()})
	}
	return fs
}

// runSchema prints the catalogue: every command with its usage, help, flags,
// examples, tier, admin need and release, the global flags, the envelope,
// and every exit and error code. It is made from the command table, the
// flag dictionary and the error catalog, and the site docs are made from
// it. The confirm rows come from the same table as the Safety line of help.
func runSchema(c call) (Result, *out.Error) {
	cmds := make([]schemaCommand, 0, len(leaves))
	var text strings.Builder
	for _, l := range leaves {
		t, _ := tier.TierOf(l.Key)
		confirm := []schemaConfirm{}
		for _, c := range tier.ConfirmsOf(l.Key) {
			confirm = append(confirm, schemaConfirm{c.Tier.String(), c.Flag, c.When})
		}
		cmds = append(cmds, schemaCommand{
			Path: "zoyya " + l.Command(), Usage: usageLine(l), Short: l.Short, Long: longOf(l, c.built),
			Example: strings.Join(l.Examples, "\n"), Runnable: true,
			Noun: l.Key.Scope, Area: l.Key.Area, Verb: l.Key.Verb,
			Flags: schemaFlags(l.Flags), Tier: t.String(), Admin: tier.AdminOf(l.Key), Release: l.Release, Confirm: confirm,
		})
		fmt.Fprintf(&text, "%-9s %s\n", t, l.Command())
	}
	codes := []schemaErrorCode{}
	for _, ci := range out.Catalog() {
		codes = append(codes, schemaErrorCode{string(ci.Code), ci.Exit})
	}
	return Result{Data: map[string]any{
		"name":         "zoyya",
		"version":      c.version,
		"contract":     out.Contract,
		"commands":     cmds,
		"global_flags": schemaFlags(globalFlags),
		"envelope":     schemaEnvelope,
		"exit_codes":   schemaExitCodes,
		"error_codes":  codes,
		"request_limit": map[string]any{
			"per_second":       api.RatePerSecond,
			"burst":            api.RateBurst,
			"open_connections": api.ConnsPerAccount,
			"error_code":       out.ServiceDenied,
			"meaning": "zoyyad takes per_second calls a second from one account, in bursts of up to burst, " +
				"over at most open_connections connections at once; a call past that answers error_code and changes nothing",
		},
	}, Text: text.String()}, nil
}
