package daemon

import (
	"context"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// importShown is how many rules the text a person confirms names; the rest
// are counted.
const importShown = 5

// importNeed is the evaluator of `import`. The rules come from a file that
// anyone may have written, so each is checked as `rule create` checks it,
// and the import is for a person whatever the rules are: a file may allow,
// or deny every connection. A rule like a local rule already there is left
// out. The rules are appended after the local rules, each with a new id.
func (s *Server) importNeed(ctx context.Context, c Call) (Need, *out.Error) {
	var a api.ImportArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if a.Held != "" {
		return s.importHeldNeed(ctx, c, a)
	}
	if len(a.Rules) == 0 {
		return Need{}, out.Usage("import needs one rule or more")
	}
	if len(a.Rules) > rules.MaxRules {
		return Need{}, out.Usage("import takes at most %d rules", rules.MaxRules)
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	now := s.now()
	next := snap.Local()
	have := map[string]bool{}
	for _, r := range next.Rules {
		have[ruleKey(r)] = true
	}
	data := api.ImportData{RuleWriteData: api.RuleWriteData{Rules: []api.RuleData{}, Undo: []string{}}}
	var ids []string
	var shown []rules.RuleRef
	protected := false
	var programs []programField
	allows := 0
	for i, ir := range a.Rules {
		at := func(oe *out.Error) *out.Error {
			oe.Message = "rule " + strconv.Itoa(i+1) + " of the file: " + oe.Message
			return oe
		}
		if oe := comingSoon(ir.Fields); oe != nil {
			return Need{}, at(oe)
		}
		r, err := rules.ApplyFields(rules.Rule{}, ir.Fields, now)
		if err != nil {
			return Need{}, at(ruleInvalid(err))
		}
		if ended(r, now) {
			return Need{}, at(out.Usage("--expires: the end time has passed").WithHint("leave the rule out of the file"))
		}
		pf, oe := s.programChecks("rule "+strconv.Itoa(i+1)+" of the file: ", ir.Fields, r)
		if oe != nil {
			return Need{}, oe
		}
		programs = append(programs, pf...)
		r.Off = ir.Off
		if key := ruleKey(r); have[key] {
			data.Same++
			continue
		} else {
			have[key] = true
		}
		if r.ID, err = rules.NewID(next); err != nil {
			return Need{}, out.Errf(out.ServiceDenied, "run it again", "zoyyad could not name the rule")
		}
		next.Rules = append(next.Rules, r)
		ref := rules.RuleRef{Origin: rules.OriginLocal, Number: len(next.Rules), Rule: r}
		data.Rules = append(data.Rules, ruleData(ref, s.now))
		ids = append(ids, r.ID)
		protected = protected || r.Protected
		if r.Action == rules.ActionAllow {
			allows++
		}
		if len(shown) < importShown {
			shown = append(shown, ref)
		}
	}
	ch, oe := planRules(snap, next)
	if oe != nil {
		return Need{}, oe
	}
	if len(ids) > 0 {
		data.Undo = []string{removeCommand(ids, protected)}
	}
	build := func(c cut) string {
		text := "import " + strconv.Itoa(len(ids)) + " rule(s), " + strconv.Itoa(allows) + " of them allow"
		for i, ref := range shown {
			sep := ", "
			if i == 0 {
				sep = ": "
			}
			text += sep + shownRule(ref, c, false)
		}
		if more := len(ids) - len(shown); more > 0 {
			text += ", and " + strconv.Itoa(more) + " more"
		}
		return text
	}
	text := build(whole)
	if len(ids) == 1 {
		var fits bool
		text, fits = shorten(hostPattern(shown[0].Rule), build)
		if oe := patternFits(tier.TierPerson, fits); oe != nil {
			return Need{}, oe
		}
	}
	args := []store.Arg{{Name: "format", Value: a.Format}, {Name: "rules", Value: strconv.Itoa(len(ids))}}
	need := s.ruleNeed(0, snap, "import", tier.TierPerson, "FILE", text, ch, args, data.RuleWriteData)
	// The answer carries the count of rules left out, in the plan and in
	// the preview of a dry run.
	plan := need.Plan.(rulePlan)
	data.RuleWriteData = plan.data
	plan.answer = data
	plan.programs = programs
	need.Plan = plan
	preview := data
	preview.DryRun = true
	need.Preview = preview
	need.Command = "sudo zoyya import FILE  # the same file, again"
	return need, nil
}

// removeCommand is the command that removes the rules ids, with the --yes it
// needs: for a protected rule among them, or for more than three.
func removeCommand(ids []string, protected bool) string {
	cmd := "sudo zoyya rule remove " + strings.Join(ids, " ")
	if protected || len(ids) > 3 {
		cmd += " --yes"
	}
	return cmd
}

// ruleKey is what makes two rules alike for an import: their fields and
// whether they are on. The id and the origin are not part of it.
func ruleKey(r rules.Rule) string {
	var b strings.Builder
	for _, f := range rules.FieldValues(r) {
		b.WriteString(strconv.Quote(f.Name) + "=" + strconv.Quote(f.Value) + ";")
	}
	if r.Off {
		b.WriteString("off")
	}
	return b.String()
}

func offText(r rules.Rule) string {
	if r.Off {
		return ", switched off"
	}
	return ""
}
