package daemon

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

const ruleListHint = "run `zoyya rule list` to see the rules and their numbers"

// rulePlan is what the evaluator of a rule command hands its handler.
type rulePlan struct {
	command string
	ch      config.SettingChange
	args    []store.Arg
	data    api.RuleWriteData
	answer  any // the answer when it is more than data, as for `import`
	// programs are checked for links before the write, after the tier
	// check, since the check reads the host's files.
	programs []programField
}

// result is the answer of a plan that was applied or left as it was.
func (p rulePlan) result() any {
	if p.answer != nil {
		return p.answer
	}
	return p.data
}

// ruleData is one rule as an answer shows it.
func ruleData(ref rules.RuleRef, now func() time.Time) api.RuleData {
	state := "on"
	switch {
	case ref.Rule.Off:
		state = "off"
	case ended(ref.Rule, now()):
		state = "ended"
	}
	fields := rules.FieldValues(ref.Rule)
	if fields == nil {
		fields = []rules.Field{}
	}
	return api.RuleData{Number: ref.Number, Origin: ref.Origin.String(), ID: ref.Rule.ID, Fields: fields, State: state}
}

// ruleList answers `rule list`: the rules in force in the order in which
// they win, managed rules first.
func (s *Server) ruleList(ctx context.Context, c Call) (any, *out.Error) {
	var a api.RuleListArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	if a.Kind != "" && a.Kind != "user" {
		return nil, out.Usage("--kind of rule list takes user").WithHint(ruleListHint)
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return nil, noConfig()
	}
	find := strings.ToLower(a.Find)
	d := api.RuleListData{Mode: string(config.ModeInForce(snap.Mode())), Rules: []api.RuleData{}}
	for _, ref := range snap.Matcher().Ordered() {
		if a.Kind == "user" && ref.Origin != rules.OriginLocal {
			continue
		}
		rd := ruleData(ref, s.now)
		if find != "" && !ruleHas(rd, find) {
			continue
		}
		d.Rules = append(d.Rules, rd)
	}
	return d, nil
}

// ruleHas reports whether the id or a field of the rule holds find, which
// is in lower case.
func ruleHas(rd api.RuleData, find string) bool {
	if strings.Contains(strings.ToLower(rd.ID), find) {
		return true
	}
	for _, f := range rd.Fields {
		if strings.Contains(strings.ToLower(f.Value), find) {
			return true
		}
	}
	return false
}

// ruleShow answers `rule show`: one rule and why it is on or off.
func (s *Server) ruleShow(ctx context.Context, c Call) (any, *out.Error) {
	var a api.RuleNameArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return nil, noConfig()
	}
	ref, oe := findRule(snap, a.Name, false)
	if oe != nil {
		return nil, oe
	}
	now := s.now()
	notes := []rules.Note{}
	for _, n := range rules.Check(rules.Set{Rules: []rules.Rule{ref.Rule}}, now, runtime.GOOS) {
		n.Number = ref.Number
		notes = append(notes, n)
	}
	why := "it is on and applies in every profile"
	switch {
	case ref.Rule.Off:
		why = "it is switched off; switch it on with `sudo zoyya rule edit " + ruleName(ref) + " --off=false`"
	case ended(ref.Rule, now):
		why = "its end time " + ref.Rule.Expires.String() + " has passed, so it no longer applies"
	case ref.Rule.Expires.Kind == rules.ExpiresAt:
		why = "it is on until " + ref.Rule.Expires.String()
	case ref.Origin == rules.OriginManaged:
		why = "it is on, set by whoever manages this computer"
	}
	return api.RuleShowData{Rule: ruleData(ref, s.now), Why: why, Notes: notes}, nil
}

// ruleCheck answers `rule check` for the rules in force.
func (s *Server) ruleCheck(ctx context.Context, _ Call) (any, *out.Error) {
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return nil, noConfig()
	}
	now := s.now()
	d := api.RuleCheckData{Notes: []api.RuleNote{}}
	for _, set := range []rules.Set{snap.ManagedRules(), snap.Local()} {
		d.Rules += len(set.Rules)
		origin := rules.OriginLocal
		if len(set.Rules) > 0 {
			origin = set.Rules[0].Origin
		}
		for _, n := range rules.Check(set, now, runtime.GOOS) {
			d.Notes = append(d.Notes, api.RuleNote{Origin: origin.String(), Note: n})
		}
	}
	return d, nil
}

// findRule finds the rule a person named: its number in rules.toml, or its
// id. Only a local rule can be changed, so with change a managed one is
// refused.
func findRule(snap *config.Snapshot, name string, change bool) (rules.RuleRef, *out.Error) {
	local := snap.Local().Rules
	if n, err := strconv.Atoi(name); err == nil && name == strconv.Itoa(n) {
		if n < 1 || n > len(local) {
			return rules.RuleRef{}, out.Errf(out.RuleNotFound, ruleListHint, "there is no rule %d", n)
		}
		return rules.RuleRef{Origin: rules.OriginLocal, Number: n, Rule: local[n-1]}, nil
	}
	if name != "" {
		for i, r := range local {
			if r.ID == name {
				return rules.RuleRef{Origin: rules.OriginLocal, Number: i + 1, Rule: r}, nil
			}
		}
		for i, r := range snap.ManagedRules().Rules {
			if r.ID != name {
				continue
			}
			if change {
				return rules.RuleRef{}, out.Errf(out.ManagedLocked, "ask whoever manages this computer to change it",
					"rule %.64q is set by the managed policy and a local change cannot override it", name)
			}
			return rules.RuleRef{Origin: rules.OriginManaged, Number: i + 1, Rule: r}, nil
		}
	}
	return rules.RuleRef{}, out.Errf(out.RuleNotFound, ruleListHint, "there is no rule %.64q", name)
}

// comingSoon refuses the fields this release does not carry: profiles and
// rule groups, incoming connections, and the ends that wait on an event
// (quit, logout, restart), which only the parts of the next releases see.
func comingSoon(fields map[string]string) *out.Error {
	soon := func(what string) *out.Error {
		return out.Errf(out.NotBuilt, "leave it out; `zoyya schema` lists what each command takes", "%s: Coming soon", what)
	}
	for _, f := range []string{"profile", "group"} {
		if _, ok := fields[f]; ok {
			return soon("--" + f)
		}
	}
	if fields["direction"] == "incoming" {
		return soon("--direction incoming")
	}
	switch e := fields["expires"]; e {
	case "quit", "logout", "restart":
		return soon("--expires " + e)
	}
	return nil
}

// withAccount returns fields with a login name of the field account replaced
// by its user id, which is what a rule holds: the person who confirms the
// rule, its undo and the file all show the id the kernel is asked for. A
// number is taken as it is.
func (s *Server) withAccount(fields map[string]string) (map[string]string, *out.Error) {
	name := fields["account"]
	if name == "" || strings.Trim(name, "0123456789") == "" {
		return fields, nil
	}
	uid, ok := s.accounts.UID(name)
	if !ok {
		return nil, out.Errf(out.RuleInvalid, "give the user id: `id -u NAME` prints it, also for an account of a directory service",
			"--account: there is no account %.64q in /etc/passwd", name)
	}
	fields = maps.Clone(fields)
	fields["account"] = strconv.FormatUint(uint64(uid), 10)
	return fields, nil
}

// ruleInvalid is the answer to fields that do not make a rule. The faults
// name a field and say what it takes; they hold no value from the request.
func ruleInvalid(err error) *out.Error {
	var ve *rules.ValidationError
	if errors.As(err, &ve) && len(ve.Faults) > 0 {
		msgs := make([]string, 0, len(ve.Faults))
		for _, f := range ve.Faults {
			msgs = append(msgs, "--"+f.Field+": "+f.Msg)
		}
		return out.Errf(out.RuleInvalid, "see the fields with `zoyya schema`", "%s", strings.Join(msgs, "; "))
	}
	return out.Errf(out.RuleInvalid, "see the fields with `zoyya schema`", "the fields do not make a rule")
}

// planRules plans the write of next and names the state a person confirms.
func planRules(snap *config.Snapshot, next rules.Set) (config.SettingChange, *out.Error) {
	ch, err := config.PlanRules(snap, next)
	var oe *out.Error
	switch {
	case errors.As(err, &oe):
		return ch, oe
	case err != nil:
		return ch, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not plan the change")
	}
	return ch, nil
}

// ruleCreateNeed is the evaluator of `rule create`. A rule that allows, or
// a deny or ask rule for any program and any host, needs the person.
func (s *Server) ruleCreateNeed(ctx context.Context, c Call) (Need, *out.Error) {
	var a api.RuleChangeArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if oe := comingSoon(a.Fields); oe != nil {
		return Need{}, oe
	}
	var oe *out.Error
	if a.Fields, oe = s.withAccount(a.Fields); oe != nil {
		return Need{}, oe
	}
	if v, ok := a.Fields["account"]; ok && v == "" {
		return Need{}, out.Usage("--account is empty").WithHint("give a login name or a user id, or leave --account out for every account")
	}
	if _, ok := a.Fields["off"]; ok {
		return Need{}, out.Usage("--off is a flag of rule edit").WithHint("see the fields with `zoyya schema`")
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	now := s.now()
	r, err := rules.ApplyFields(rules.Rule{}, a.Fields, now)
	if err != nil {
		return Need{}, ruleInvalid(err)
	}
	programs, oe := s.programChecks("", a.Fields, r)
	if oe != nil {
		return Need{}, oe
	}
	if ended(r, now) {
		return Need{}, out.Usage("--expires: the end time has passed").WithHint("give a span such as 5m, or a time to come")
	}
	next := snap.Local()
	if r.ID, err = rules.NewID(next); err != nil {
		return Need{}, out.Errf(out.ServiceDenied, "run it again", "zoyyad could not name the rule")
	}
	next.Rules = append(next.Rules, r)
	ch, oe := planRules(snap, next)
	if oe != nil {
		return Need{}, oe
	}
	ref := rules.RuleRef{Origin: rules.OriginLocal, Number: len(next.Rules), Rule: r}
	t := tier.TierChange
	if createLoosens(r) {
		t = tier.TierPerson
	}
	flags := rules.FieldValues(r)
	data := api.RuleWriteData{Rules: []api.RuleData{ruleData(ref, s.now)}, Changed: true,
		Undo: []string{removeCommand([]string{r.ID}, r.Protected)}}
	return withPrograms(s.ruleNeed(0, snap, "rule create", t, flagText(flags), "create rule "+strconv.Itoa(ref.Number)+": "+flagText(flags),
		ch, fieldArgs(flags), data), programs), nil
}

// ruleEditNeed is the evaluator of `rule edit`. A change of a protected
// rule needs --yes; any change but its note and its protection can narrow
// a deny rule or widen an allow rule, so it needs the person.
func (s *Server) ruleEditNeed(ctx context.Context, c Call) (Need, *out.Error) {
	var a api.RuleChangeArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if len(a.Fields) == 0 {
		return Need{}, out.Usage("rule edit needs a field to change, or --off").WithHint("see the fields with `zoyya schema`")
	}
	if oe := comingSoon(a.Fields); oe != nil {
		return Need{}, oe
	}
	var oe *out.Error
	if a.Fields, oe = s.withAccount(a.Fields); oe != nil {
		return Need{}, oe
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	ref, oe := findRule(snap, a.Name, true)
	if oe != nil {
		return Need{}, oe
	}
	fields := maps.Clone(a.Fields)
	r := ref.Rule
	if v, ok := fields["off"]; ok {
		delete(fields, "off")
		switch v {
		case "true":
			r.Off = true
		case "false":
			r.Off = false
		default:
			return Need{}, out.Usage("--off is true or false")
		}
	}
	now := s.now()
	r, err := rules.ApplyFields(r, fields, now)
	if err != nil {
		return Need{}, ruleInvalid(err)
	}
	programs, oe := s.programChecks("", fields, r)
	if oe != nil {
		return Need{}, oe
	}
	next := snap.Local()
	next.Rules[ref.Number-1] = r
	ch, oe := planRules(snap, next)
	if oe != nil {
		return Need{}, oe
	}
	t, yes := tier.TierChange, tier.Tier(0)
	if ref.Rule.Protected {
		t, yes = tier.TierProtected, tier.TierProtected
	}
	for name := range a.Fields {
		if name != "note" && name != "protected" {
			t = tier.TierPerson
		}
	}
	num, name := strconv.Itoa(ref.Number), ruleName(ref)
	changed := editFlags(a.Fields, r)
	undo := "sudo zoyya rule edit " + name + " " + flagText(editFlags(a.Fields, ref.Rule))
	if r.Protected {
		undo += " --yes" // the rule the undo edits is protected
	}
	data := api.RuleWriteData{Rules: []api.RuleData{ruleData(rules.RuleRef{Origin: rules.OriginLocal, Number: ref.Number, Rule: r}, s.now)},
		Changed: !ch.Same, Undo: []string{undo}}
	return withPrograms(s.ruleNeed(yes, snap, "rule edit", t, name+" "+flagText(changed), "edit rule "+num+": "+flagText(changed),
		ch, append([]store.Arg{{Name: "name", Value: name}}, fieldArgs(changed)...), data), programs), nil
}

// editFlags are the flags of an edit, with the values r holds: the new
// rule for the change, the old one for its undo. A cleared field is the
// empty text.
func editFlags(asked map[string]string, r rules.Rule) []rules.Field {
	names := make([]string, 0, len(asked))
	for n := range asked {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]rules.Field, 0, len(names))
	for _, n := range names {
		v := rules.FieldOf(r, n)
		if n == "off" {
			v = strconv.FormatBool(r.Off)
		}
		if v == "" && (n == "children" || n == "signed" || n == "priority" || n == "protected") {
			v = "false"
		}
		out = append(out, rules.Field{Name: n, Value: v})
	}
	return out
}

// ruleRemoveNeed is the evaluator of `rule remove`. More than three rules
// at once need --yes, so does a protected rule; a deny or ask rule needs
// the person, since without it the connections it stops pass.
func (s *Server) ruleRemoveNeed(ctx context.Context, c Call) (Need, *out.Error) {
	var a api.RuleRemoveArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	if len(a.Names) == 0 {
		return Need{}, out.Usage("rule remove needs one rule or more").WithHint(ruleListHint)
	}
	if len(a.Names) > rules.MaxRules {
		return Need{}, out.Usage("rule remove takes at most %d rules", rules.MaxRules)
	}
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return Need{}, noConfig()
	}
	byNumber := map[int]rules.RuleRef{}
	for _, name := range a.Names {
		ref, oe := findRule(snap, name, true)
		if oe != nil {
			return Need{}, oe
		}
		byNumber[ref.Number] = ref
	}
	nums := make([]int, 0, len(byNumber))
	for n := range byNumber {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	t, yes := tier.TierChange, tier.Tier(0)
	if len(nums) > 3 {
		t, yes = tier.TierDangerous, tier.TierDangerous
	}
	next := snap.Local()
	data := api.RuleWriteData{Rules: []api.RuleData{}, Changed: true, Undo: []string{}}
	names := make([]string, 0, len(nums))
	for i := len(nums) - 1; i >= 0; i-- {
		ref := byNumber[nums[i]]
		next.Rules = slices.Delete(next.Rules, ref.Number-1, ref.Number)
		switch {
		case ref.Rule.Action == rules.ActionDeny || ref.Rule.Action == rules.ActionAsk:
			t = tier.TierPerson
		}
		if ref.Rule.Protected {
			yes = max(yes, tier.TierProtected)
			t = max(t, tier.TierProtected)
		}
	}
	var text []string
	for _, n := range nums {
		ref := byNumber[n]
		names = append(names, ruleName(ref))
		text = append(text, "rule "+strconv.Itoa(n)+" ("+flagText(rules.FieldValues(ref.Rule))+")")
		data.Rules = append(data.Rules, ruleData(ref, s.now))
		data.Undo = append(data.Undo, "sudo zoyya rule create "+flagText(rules.FieldValues(ref.Rule)))
	}
	ch, oe := planRules(snap, next)
	if oe != nil {
		return Need{}, oe
	}
	list := strings.Join(names, " ")
	args := []store.Arg{{Name: "names", Value: list}}
	return s.ruleNeed(yes, snap, "rule remove", t, list, "remove "+strings.Join(text, ", "), ch, args, data), nil
}

// ruleNeed is the Need of a rule command.
func (s *Server) ruleNeed(yes tier.Tier, snap *config.Snapshot, command string, t tier.Tier, line, text string,
	ch config.SettingChange, args []store.Arg, data api.RuleWriteData) Need {
	data.Changed = !ch.Same
	preview := data
	preview.DryRun = true
	return Need{
		Tier: t, Yes: yes, Command: "sudo zoyya " + command + " " + line, Text: text, Preview: preview,
		Plan:  rulePlan{command: command, ch: ch, args: args, data: data},
		State: planState(snap, ch),
	}
}

// withPrograms hands the programs of a rule command to its handler's link
// check.
func withPrograms(n Need, pf []programField) Need {
	p := n.Plan.(rulePlan)
	p.programs = pf
	n.Plan = p
	return n
}

// ruleWrite applies the plan of a rule command. The audit row is written
// before the file, as for `config set`.
func (s *Server) ruleWrite(ctx context.Context, c Call) (any, *out.Error) {
	p, ok := c.Plan.(rulePlan)
	w, isWriter := s.cfg.Store.(ConfigWriter)
	if !ok || !isWriter {
		return nil, out.Errf(out.TierMissing, "this is a bug in Zoyya: report it", "the rule command has no plan")
	}
	if oe := s.refuseLinks(p.programs); oe != nil {
		return nil, oe
	}
	if p.ch.Same {
		return p.result(), nil
	}
	if s.cfg.Audit == nil {
		return nil, logRefused()
	}
	id := c.Identity
	who, name := authorOf(c)
	var applyErr error
	err := s.cfg.Audit.Change(ctx, store.Entry{
		Who: who, Account: strconv.FormatUint(uint64(id.UID), 10), PID: id.PID, AgentName: name,
		Command: p.command, StateBefore: p.ch.Base, Args: p.args,
	}, func(ctx context.Context) (string, error) {
		snap, err := w.ApplyChange(ctx, p.ch)
		if err != nil {
			applyErr = err
			return "", err
		}
		if d, ok := p.answer.(api.ImportData); ok && len(d.Held) > 0 {
			d.Waits = modeWait(snap)
			p.answer = d
		}
		fs, _ := snap.File(p.ch.File)
		return fs.Hash, nil
	})
	switch {
	case applyErr != nil:
		return nil, s.writeFailed(applyErr)
	case errors.Is(err, store.ErrOutcomeNotRecorded):
		s.cfg.Log.Error("zoyyad wrote the rules and could not record the outcome", "command", p.command, "error", err)
		return Reply{Data: p.result(), Warnings: []string{
			"the change was applied and the row with its outcome was not written: the audit row of the change stays pending"}}, nil
	case err != nil:
		return nil, logRefused()
	}
	return p.result(), nil
}

// createLoosens reports whether a new rule can let a connection pass that
// passes no more, or can stop most connections: an allow, or a deny or ask
// for every program whose destination is not narrow (rules.NarrowDestination:
// one host, a domain below a public suffix, an IPv4 /24 or IPv6 /64 at
// most), which a person decides.
func createLoosens(r rules.Rule) bool {
	if r.Action == rules.ActionAllow {
		return true
	}
	if r.Action != rules.ActionDeny && r.Action != rules.ActionAsk {
		return false
	}
	anyProgram := (r.Program == "" || r.Program == "*") && r.Group == ""
	return anyProgram && (!rules.NarrowDestination(r) || onPublicSuffix(r))
}

// onPublicSuffix reports whether the host of r, or the plain labels of its
// glob after the last wildcard, is a public suffix (co.uk, github.io): a
// registry of many owners, from the public suffix list. It lives here, not
// in rules.NarrowDestination, so the list is linked into zoyyad only, which
// has it already (internal/store), and not into the zoyya command.
func onPublicSuffix(r rules.Rule) bool {
	if r.IP != "" || r.Host == "" {
		return false
	}
	labels := strings.Split(strings.ToLower(r.Host), ".")
	switch r.Match {
	case rules.MatchExact:
		if len(labels) == 1 {
			return false // one machine name
		}
	case rules.MatchDomain, rules.MatchGlob:
		all := labels
		for i, l := range all {
			if strings.ContainsAny(l, "*?") {
				labels = all[i+1:] // the plain labels after the last wildcard
			}
		}
	default:
		return false
	}
	name := strings.Join(labels, ".")
	ps, _ := publicsuffix.PublicSuffix(name)
	return name != "" && ps == name
}

// ruleName is how a command and an undo name a rule: its id, which does
// not move when a rule above it is removed. Every local rule has one once
// zoyyad read the file; the number stands in only for a rule whose id
// could not be drawn.
func ruleName(ref rules.RuleRef) string {
	if ref.Rule.ID != "" {
		return ref.Rule.ID
	}
	return strconv.Itoa(ref.Number)
}

func ended(r rules.Rule, now time.Time) bool {
	return r.Expires.Kind == rules.ExpiresAt && !r.Expires.End.After(now)
}

// flagText writes fields as flags, each value quoted for a shell.
func flagText(fields []rules.Field) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, "--"+f.Name+" "+shellQuote(f.Value))
	}
	return strings.Join(parts, " ")
}

func fieldArgs(fields []rules.Field) []store.Arg {
	args := make([]store.Arg, 0, len(fields))
	for _, f := range fields {
		args = append(args, store.Arg{Name: f.Name, Value: f.Value})
	}
	return args
}
