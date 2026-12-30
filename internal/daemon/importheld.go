package daemon

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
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
	if oe := s.checkHeldMode(ctx, snap, hp, c.Identity); oe != nil {
		return Need{}, oe
	}
	programs, oe := s.checkHeldRules(hp.Added)
	if oe != nil {
		return Need{}, oe
	}

	data := api.ImportData{Held: hp.Parts, RuleWriteData: api.RuleWriteData{Rules: []api.RuleData{}, Undo: heldUndo(hp)}}
	for _, ref := range hp.Added {
		data.Rules = append(data.Rules, ruleData(ref, s.now))
	}
	need := s.ruleNeed(0, snap, "import", tier.TierPerson, shellQuote(hp.Path), heldText(hp), hp.SettingChange, heldArgs(hp), data.RuleWriteData)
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
// stricter name, and a strict one that would lock the caller out.
func (s *Server) checkHeldMode(ctx context.Context, snap *config.Snapshot, hp config.HeldPlan, id Identity) *out.Error {
	if hp.OldMode == hp.NewMode {
		return nil
	}
	if config.ModeRelease(hp.NewMode) != "" {
		return out.Errf(out.NotBuilt, "set another mode in the file, then run it again", "mode %s: Coming soon", hp.NewMode)
	}
	_, oe := s.strictCheck(ctx, snap, config.SettingChange{Key: "mode",
		Old: config.Value{Text: string(hp.OldMode)}, New: config.Value{Text: string(hp.NewMode)}}, id)
	return oe
}

// checkHeldRules holds the rules the edit adds to what `rule create` takes:
// a field of a later release would make a rule that matches or lasts longer
// than it says. It returns their programs for the link check of the write.
func (s *Server) checkHeldRules(added []rules.RuleRef) ([]programField, *out.Error) {
	var programs []programField
	for _, ref := range added {
		prefix := "rule " + strconv.Itoa(ref.Number) + " of the file: "
		fields := map[string]string{}
		for _, f := range rules.FieldValues(ref.Rule) {
			fields[f.Name] = f.Value
		}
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

// heldText is what the person confirms. The person check cuts a long text,
// so the counts that matter come first and the rules after them.
func heldText(hp config.HeldPlan) string {
	var parts, shown []string
	if hp.OldMode != hp.NewMode {
		parts = append(parts, fmt.Sprintf("mode %s to %s", hp.OldMode, hp.NewMode))
	}
	if n := len(hp.Added); n > 0 {
		parts = append(parts, fmt.Sprintf("%d rule(s) added, %d of them allow", n,
			countRules(hp.Added, func(r rules.Rule) bool { return r.Action == rules.ActionAllow })))
		shown = append(shown, showRules("add", hp.Added))
	}
	if n := len(hp.Removed); n > 0 {
		parts = append(parts, fmt.Sprintf("%d rule(s) removed or changed, %d of them protected", n,
			countRules(hp.Removed, func(r rules.Rule) bool { return r.Protected })))
		shown = append(shown, showRules("remove", hp.Removed))
	}
	for _, ch := range hp.Settings {
		p := fmt.Sprintf("%s from %q to %q", ch.Key, valueText(ch.Old), valueText(ch.New))
		if !config.KeyInForce(ch.Key) {
			p += " (" + config.NotInForceText + ")"
		}
		parts = append(parts, p)
	}
	return "apply the held hand edit of " + hp.File + ": " + strings.Join(append(parts, shown...), "; ")
}

func countRules(refs []rules.RuleRef, is func(rules.Rule) bool) int {
	n := 0
	for _, ref := range refs {
		if is(ref.Rule) {
			n++
		}
	}
	return n
}

// showRules names the first importShown rules of refs and counts the rest.
func showRules(verb string, refs []rules.RuleRef) string {
	var shown []string
	for _, ref := range refs[:min(len(refs), importShown)] {
		shown = append(shown, "rule "+strconv.Itoa(ref.Number)+" ("+flagText(rules.FieldValues(ref.Rule))+offText(ref.Rule)+")")
	}
	text := verb + " " + strings.Join(shown, ", ")
	if more := len(refs) - len(shown); more > 0 {
		text += ", and " + strconv.Itoa(more) + " more"
	}
	return text
}

// heldUndo are the commands that bring back what was in force before: the
// rules taken out come first, so nothing they stop passes meanwhile.
func heldUndo(hp config.HeldPlan) []string {
	undo := []string{}
	for _, ref := range hp.Removed {
		if !ref.Rule.Off { // a rule that was off decided nothing
			undo = append(undo, "sudo zoyya rule create "+flagText(rules.FieldValues(ref.Rule)))
		}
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
	if hp.OldMode != hp.NewMode {
		undo = append(undo, "sudo zoyya config set mode "+string(hp.OldMode))
	}
	for _, ch := range hp.Settings {
		if config.KeyInForce(ch.Key) { // config set refuses the others
			undo = append(undo, "sudo zoyya config set "+shellQuote(ch.Key)+" "+shellQuote(valueText(ch.Old)))
		}
	}
	return undo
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
