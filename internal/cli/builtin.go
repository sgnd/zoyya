package cli

import (
	"fmt"
	"strings"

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
}

type handler func(c call) (Result, *out.Error)

// handlers are the commands that are built. Every other leaf answers
// NOT_BUILT until its row lands.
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

	{Scope: "connection", Verb: "list"}: runConnectionList,
	{Scope: "connection", Verb: "show"}: runConnectionShow,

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
}

// daemonChecks are the commands above read tier whose handler only asks
// zoyyad, which checks the tier of each call itself: the command line does not
// run them past a tier it cannot check, because it sends everything to the
// daemon and the daemon decides. Each is change tier at the base.
var daemonChecks = map[tier.Key]bool{
	{Scope: "config", Verb: "set"}:        true,
	{Scope: "service", Verb: "stop"}:      true,
	{Scope: "service", Verb: "uninstall"}: true,
	{Scope: "rule", Verb: "create"}:       true,
	{Scope: "rule", Verb: "edit"}:         true,
	{Scope: "rule", Verb: "remove"}:       true,
	{Verb: "import"}:                      true,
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

type schemaCommand struct {
	Command string          `json:"command"`
	Noun    string          `json:"noun,omitempty"`
	Area    string          `json:"area,omitempty"`
	Verb    string          `json:"verb"`
	Flags   []string        `json:"flags"`
	Tier    string          `json:"tier"`
	Admin   bool            `json:"admin"`
	Release string          `json:"release"`
	Confirm []schemaConfirm `json:"confirm"`
}

// runSchema prints every path with its noun, area, verb, flags, tier,
// whether it needs admin, and its release. The confirm rows come from the
// same table as the Safety line of help.
func runSchema(call) (Result, *out.Error) {
	cmds := make([]schemaCommand, 0, len(leaves))
	var text strings.Builder
	for _, l := range leaves {
		t, _ := tier.TierOf(l.Key)
		confirm := []schemaConfirm{}
		for _, c := range tier.ConfirmsOf(l.Key) {
			confirm = append(confirm, schemaConfirm{c.Tier.String(), c.Flag, c.When})
		}
		flags := l.Flags
		if flags == nil {
			flags = []string{}
		}
		cmds = append(cmds, schemaCommand{
			Command: l.Command(), Noun: l.Key.Scope, Area: l.Key.Area, Verb: l.Key.Verb,
			Flags: flags, Tier: t.String(), Admin: tier.AdminOf(l.Key), Release: l.Release, Confirm: confirm,
		})
		fmt.Fprintf(&text, "%-9s %s\n", t, l.Command())
	}
	return Result{Data: map[string]any{"global_flags": globalFlags, "commands": cmds}, Text: text.String()}, nil
}
