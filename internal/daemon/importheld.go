package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// heldPlanner is a config store that can plan the held parts of a hand edit.
type heldPlanner interface {
	PlanHeld(name string) (config.HeldPlan, error)
}

// importHeldNeed is the evaluator of `import` of a config file with parts of
// a hand edit held. The store reads the file, so the request names it and
// carries nothing of its content. Every held part loosens or is not known to
// tighten, so it is a person's, like every import.
func (s *Server) importHeldNeed(ctx context.Context, c Call, a api.ImportArgs) (Need, *out.Error) {
	if len(a.Rules) > 0 || a.Format != "" {
		return Need{}, out.Usage("an import of held parts takes no rules")
	}
	p, ok := s.cfg.Store.(heldPlanner)
	if !ok {
		return Need{}, out.Errf(out.NotBuilt, "", "import of held parts is not built into this zoyyad")
	}
	hp, err := p.PlanHeld(a.Held)
	var oe *out.Error
	switch {
	case errors.As(err, &oe):
		return Need{}, oe
	case errors.Is(err, config.ErrManagedLocked):
		return Need{}, out.Errf(out.ManagedLocked, "take the setting out of the hand edit, or ask whoever manages this computer to change it",
			"the hand edit changes a setting the managed policy sets, and a local change cannot override it: %s", err.Error())
	case err != nil:
		return Need{}, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not plan the import")
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	strict, oe := s.checkHeldMode(ctx, snap, hp, c.Identity)
	if oe != nil {
		return Need{}, oe
	}
	programs, oe := s.checkHeldRules(hp.Added)
	if oe != nil {
		return Need{}, oe
	}

	text, oe := heldText(hp, strict)
	if oe != nil {
		return Need{}, oe
	}
	undo, without := s.heldUndo(hp)
	data := api.ImportData{Held: hp.Parts, NoUndo: without, Strict: strict,
		RuleWriteData: api.RuleWriteData{Rules: []api.RuleData{}, Undo: undo}}
	for _, ref := range hp.Added {
		data.Rules = append(data.Rules, ruleData(ref, s.now))
	}
	need := s.ruleNeed(0, snap, "import", tier.TierPerson, shellQuote(hp.Path), text, hp.SettingChange, heldArgs(hp), data.RuleWriteData)
	plan := need.Plan.(rulePlan)
	data.RuleWriteData = plan.data
	plan.answer, plan.programs = data, programs
	need.Plan = plan
	preview := data
	preview.DryRun = true
	need.Preview = preview
	return need, nil
}

// checkHeldMode refuses a mode of the edit as `config set mode` would: one
// this release does not build, which would let everything pass under a
// stricter name, and a strict one that would lock the caller out. The rules
// it judges are the ones the import puts in force, so an allow rule the edit
// adds counts and one it takes out does not. For a strict mode it returns
// what the mode cuts, as `config set mode` answers it.
func (s *Server) checkHeldMode(ctx context.Context, snap *config.Snapshot, hp config.HeldPlan, id Identity) (*api.StrictData, *out.Error) {
	if hp.OldMode == hp.NewMode {
		return nil, nil
	}
	if config.ModeRelease(hp.NewMode) != "" {
		return nil, out.Errf(out.NotBuilt, "set another mode in the file, then run it again", "mode %s: Coming soon", hp.NewMode)
	}
	after, err := hp.After(snap)
	if err != nil {
		return nil, out.Errf(out.RuleInvalid, "check the file with `zoyya rule check FILE`", "the rules of the file cannot be put in force")
	}
	strict, oe := s.strictCheck(ctx, after, config.SettingChange{Key: "mode",
		Old: config.Value{Text: string(hp.OldMode)}, New: config.Value{Text: string(hp.NewMode)}}, id)
	if oe != nil && oe.Suggestion != "" {
		// A rule command is refused while parts are held, so the rule goes
		// into the file.
		oe.Hint = "add an allow rule for the tunnel to the file, then import it again; as a command the rule is `" + oe.Suggestion + "`"
		oe.Suggestion = ""
	}
	return strict, oe
}

// checkHeldRules holds the rules the edit adds to what `rule create` takes:
// a field of a later release would make a rule that matches or lasts longer
// than it says. It returns their programs for the link check of the write.
func (s *Server) checkHeldRules(added []rules.RuleRef) ([]programField, *out.Error) {
	var programs []programField
	for _, ref := range added {
		prefix := "rule " + strconv.Itoa(ref.Number) + " of the file: "
		fields := ruleFieldMap(ref.Rule)
		if oe := comingSoon(fields); oe != nil {
			oe.Message = prefix + oe.Message
			return nil, oe
		}
		pf, oe := s.programChecks(prefix, fields, ref.Rule)
		if oe != nil {
			return nil, oe
		}
		programs = append(programs, pf...)
	}
	return programs, nil
}

// heldText is what the person confirms. The person check cuts a text longer
// than presence.MaxText, and a person must see everything they let through:
// the mode, every rule and every setting that loosens come first and must
// all fit, or the import is refused. A setting that tightens, or that nothing
// in this release reads, is named while there is room and counted after that.
// An edit of one rule cannot be made smaller, so its long values are
// shortened, as for `rule edit`, before it is refused. The host pattern of
// a rule it adds stays whole.
func heldText(hp config.HeldPlan, strict *api.StrictData) (string, *out.Error) {
	var mode, set, rest []string
	if hp.OldMode != hp.NewMode {
		p := fmt.Sprintf("mode %s to %s", hp.OldMode, hp.NewMode)
		if strict != nil {
			p += ", which cuts " + strings.Join(strict.Cuts, " and ")
		}
		if hp.NewMode == rules.ModeBlockAll {
			p += " and goes back after 60 seconds unless confirmed"
		}
		mode = append(mode, p)
	}
	for _, ch := range hp.Settings {
		p := fmt.Sprintf("%s from %q to %q", ch.Key, valueText(ch.Old), valueText(ch.New))
		switch {
		case !config.KeyInForce(ch.Key):
			rest = append(rest, p+" ("+config.NotInForceText+")")
		case ch.Loosens:
			set = append(set, p)
		default:
			rest = append(rest, p)
		}
	}
	pattern := slices.ContainsFunc(hp.Added, func(ref rules.RuleRef) bool { return hostPattern(ref.Rule) })
	build := func(c cut) string {
		must := slices.Clone(mode)
		for _, ref := range hp.Added {
			must = append(must, "add "+shownRule(ref, c, false))
		}
		for _, ref := range hp.Removed {
			gone := c
			if pattern { // the added one stays whole, so this one gives way
				gone.host = c.rest
			}
			must = append(must, "remove "+shownRule(ref, gone, true))
		}
		return "apply the held hand edit of " + hp.File + ": " + strings.Join(append(must, set...), "; ")
	}
	// One rule added, taken out or changed. Settings are in the other file.
	text := build(whole)
	if len(hp.Added) <= 1 && len(hp.Removed) <= 1 {
		var fits bool
		text, fits = shorten(pattern, build)
		if len(mode)+len(hp.Removed) == 0 && pattern {
			// The rule alone: no smaller part of the edit is left to try.
			if oe := patternFits(tier.TierPerson, fits); oe != nil {
				return "", oe
			}
		}
	}
	sep := "; "
	if len(mode)+len(set)+len(hp.Added)+len(hp.Removed) == 0 {
		sep = ""
	}
	left := func(n int) string {
		return sep + strconv.Itoa(n) + " more setting(s) that tighten or are " + config.NotInForceText
	}
	room := presence.MaxText
	if len(rest) > 0 {
		room -= len(left(len(rest)))
	}
	if len(text) > room {
		return "", out.Errf(out.CodeUsage,
			"apply it in parts: take some of the changes out of the file, import it, then add them back and import it again",
			"the held changes of %s do not fit in what the person check shows, so a person could not see all they confirm; nothing was changed", hp.File)
	}
	for i, p := range rest {
		if len(text)+len(sep)+len(p) > room {
			return text + left(len(rest)-i), nil
		}
		text += sep + p
		sep = "; "
	}
	return text, nil
}

// heldUndo are the commands that bring back what was in force before: the
// rules taken out come first, so nothing they stop passes meanwhile. A part
// no command brings back, because the command would be refused or would make
// something else, is named in without, with the reason.
func (s *Server) heldUndo(hp config.HeldPlan) (undo, without []string) {
	undo = []string{}
	for _, ref := range hp.Removed {
		if why := s.notCreated(ref.Rule); why != "" {
			without = append(without, "rule "+ruleName(ref)+", taken out: "+why)
			continue
		}
		undo = append(undo, "sudo zoyya rule create "+flagText(rules.FieldValues(ref.Rule)))
	}
	var ids []string
	protected := false
	for _, ref := range hp.Added {
		ids = append(ids, ruleName(ref))
		protected = protected || ref.Rule.Protected
	}
	if len(ids) > 0 {
		undo = append(undo, removeCommand(ids, protected))
	}
	switch {
	case hp.OldMode == hp.NewMode:
	case config.ModeRelease(hp.OldMode) != "":
		without = append(without, "mode "+string(hp.OldMode)+": Coming soon, so no command sets it")
	default:
		undo = append(undo, "sudo zoyya config set mode "+string(hp.OldMode))
	}
	for _, ch := range hp.Settings {
		if !config.KeyInForce(ch.Key) {
			without = append(without, ch.Key+": Coming soon, so no command sets it")
			continue
		}
		undo = append(undo, "sudo zoyya config set "+shellQuote(ch.Key)+" "+shellQuote(valueText(ch.Old)))
	}
	return undo, without
}

// notCreated says why `rule create` would not make r again as it was, or "".
func (s *Server) notCreated(r rules.Rule) string {
	fields := ruleFieldMap(r)
	switch {
	case r.Off:
		return "it was switched off, and rule create makes a rule that is on"
	case ended(r, s.now()):
		return "its end time has passed"
	case comingSoon(fields) != nil:
		return "it has a field that is Coming soon"
	}
	if _, oe := s.programChecks("", fields, r); oe != nil {
		return "it names a program without its full path, so it matched none"
	}
	return ""
}

// ruleFieldMap is r as the fields of rule create.
func ruleFieldMap(r rules.Rule) map[string]string {
	fields := map[string]string{}
	for _, f := range rules.FieldValues(r) {
		fields[f.Name] = f.Value
	}
	return fields
}

// heldArgs are the arguments of the audit row: what moved, bounded, so a
// large edit still gets its row.
func heldArgs(hp config.HeldPlan) []store.Arg {
	args := []store.Arg{{Name: "held", Value: hp.File}}
	if hp.OldMode != hp.NewMode {
		args = append(args, store.Arg{Name: "mode", Value: string(hp.NewMode)})
	}
	if hp.File == config.RulesFile {
		return append(args, store.Arg{Name: "added", Value: strconv.Itoa(len(hp.Added))},
			store.Arg{Name: "removed", Value: strconv.Itoa(len(hp.Removed))})
	}
	for _, ch := range hp.Settings {
		args = append(args, store.Arg{Name: ch.Key, Value: fmt.Sprintf("%.256s", valueText(ch.New))})
	}
	return args
}
