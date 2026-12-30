package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/ruleformat"
	"github.com/sgnd/zoyya/internal/rules"
)

// maxSkipWarnings bounds the warnings that name skipped parts of a file.
const maxSkipWarnings = 20

// onlyRules checks --only: this release moves rules alone; settings come
// with the whole configuration.
func (c call) onlyRules() *out.Error {
	for _, part := range strings.Split(c.in.flags["only"], ",") {
		switch part {
		case "", "rules":
		case "settings":
			return out.Errf(out.NotBuilt, "leave --only out, or give --only rules", "--only settings: Coming soon")
		default:
			return out.Usage("--only takes rules").WithHint("leave --only out, or give --only rules")
		}
	}
	return nil
}

// runExport writes the local rules to a new file as rules.toml, in the
// order of rules.toml, with their ids and whether each is on.
func runExport(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "the file to write")
	if oe != nil {
		return Result{}, oe
	}
	if oe := c.onlyRules(); oe != nil {
		return Result{}, oe
	}
	switch kind := c.in.flags["kind"]; kind {
	case "", "user":
	case "default", "platform", "third-party", "recent":
		return Result{}, out.Errf(out.NotBuilt, "leave --kind out, or give --kind user", "--kind %s: Coming soon", kind)
	default:
		return Result{}, out.Usage("--kind of export takes user").WithHint("leave --kind out, or give --kind user")
	}
	a := c.ask("rule list", api.RuleListArgs{Kind: "user"}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.RuleListData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	local := slices.DeleteFunc(slices.Clone(d.Rules), func(r api.RuleData) bool { return r.Origin != "local" })
	slices.SortFunc(local, func(x, y api.RuleData) int { return x.Number - y.Number })
	rs := make([]rules.Rule, 0, len(local))
	for _, rd := range local {
		fields := map[string]string{}
		for _, f := range rd.Fields {
			fields[f.Name] = f.Value
		}
		r, err := rules.ApplyFields(rules.Rule{}, fields, c.env.now())
		if err != nil {
			return Result{}, out.Errf(out.RuleInvalid, "check the rules with `zoyya rule check`", "rule %d cannot be written: %s",
				rd.Number, plain(strings.ReplaceAll(err.Error(), "\n", "; ")))
		}
		r.ID, r.Off = rd.ID, rd.State == "off"
		rs = append(rs, r)
	}
	data, err := ruleformat.Export(rs)
	if err != nil {
		return Result{}, out.Errf(out.RuleInvalid, "check the rules with `zoyya rule check`", "the rules cannot be written")
	}
	path := names[0]
	// A new file only: an export never writes over one.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Result{}, out.Errf(out.CodeUsage, "name a new file in a folder you can write", "cannot make %.256q", path)
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return Result{}, out.Errf(out.CodeUsage, "name a new file in a folder you can write", "cannot write %.256q", path)
	}
	res := map[string]any{"file": path, "rules": len(rs)}
	return Result{Data: res, Text: fmt.Sprintf("%d rule(s) written to %s\n", len(rs), plain(path))}, nil
}

// runImport reads a file of rules and asks zoyyad to add them. zoyyad
// checks each rule again, and the import is for a person. zoyyad's own
// config file with parts of a hand edit held is applied whole instead.
func runImport(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "the file to read")
	if oe != nil {
		return Result{}, oe
	}
	if oe := c.onlyRules(); oe != nil {
		return Result{}, oe
	}
	format := c.in.flags["format"]
	if format == "" {
		format = ruleformat.Zoyya
	}
	if !slices.Contains(ruleformat.Formats, format) {
		return Result{}, out.Usage("--format takes zoyya, lsrules or lulu")
	}
	path := names[0]
	if format == ruleformat.Zoyya {
		if held := c.heldFile(path); held != "" {
			return c.importHeld(held)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return Result{}, out.Errf(out.CodeUsage, "name a file you can read", "cannot read %.256q", path)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, rules.MaxFileBytes+1))
	if err != nil {
		return Result{}, out.Errf(out.CodeUsage, "name a file you can read", "cannot read %.256q", path)
	}
	res, err := ruleformat.Read(format, data, c.env.now())
	if err != nil {
		msg := err.Error()
		if !errors.Is(err, rules.ErrInvalid) && !errors.Is(err, ruleformat.ErrFormat) && !errors.Is(err, ruleformat.ErrTooLarge) {
			msg = "the file is not a file of rules"
		}
		return Result{}, out.Errf(out.RuleInvalid, "check --format, or fix the file", "%s", plain(strings.ReplaceAll(msg, "\n", "; ")))
	}
	args := api.ImportArgs{Format: format, Rules: make([]api.ImportRule, 0, len(res.Rules))}
	for _, e := range res.Rules {
		fields := map[string]string{}
		for k, v := range e.Fields {
			if k != "off" {
				fields[k] = v
			}
		}
		args.Rules = append(args.Rules, api.ImportRule{Fields: fields, Off: e.Fields["off"] == "true"})
	}
	if b, err := json.Marshal(args); err != nil || len(b) > api.MaxRequestBytes-4096 {
		return Result{}, out.Usage("the rules of the file do not fit in one request").WithHint("split the file into smaller files")
	}
	a := c.ask("import", args, c.in.flags["dry-run"] == "true", changeTimeout)
	warnings := skipWarnings(res.Skipped)
	if a.err != nil {
		return Result{Warnings: warnings}, a.err
	}
	var d api.ImportData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	text := writeText("import", d.RuleWriteData, a.resp.Meta.WouldNeed)
	if d.Same > 0 {
		text += fmt.Sprintf("%d rule(s) left out: a rule like each is there already\n", d.Same)
	}
	return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed,
		Warnings: append(warnings, a.resp.Meta.Warnings...), Text: text}, nil
}

// heldFile is the name of zoyyad's own config file at path when parts of a
// hand edit of it are held: the file of the import command that `config
// show` prints. "" for every other file, also a backup of the same name.
// A zoyyad that does not answer is reported by the import that follows.
func (c call) heldFile(path string) string {
	name := filepath.Base(path)
	if name != config.RulesFile && name != config.SettingsFile {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	// zoyyad names its folder with the links resolved. The file itself may
	// be gone: removing it is a hand edit too.
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		abs = filepath.Join(dir, name)
	}
	a := c.ask("config show", nil, false, readTimeout)
	var d config.ShowData
	if a.err != nil || decodeData(a.resp, &d) != nil {
		return ""
	}
	for _, f := range d.Files {
		if f.Name == name && len(f.Held) > 0 && f.Import == "sudo zoyya import "+abs {
			return name
		}
	}
	return ""
}

// importHeld asks zoyyad to apply the held parts of its own file name. It
// sends no content: zoyyad reads the file itself.
func (c call) importHeld(name string) (Result, *out.Error) {
	a := c.ask("import", api.ImportArgs{Held: name}, c.in.flags["dry-run"] == "true", changeTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ImportData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	verb := "applied"
	if d.DryRun {
		verb = "would be applied"
	}
	var b strings.Builder
	for _, p := range d.Held {
		fmt.Fprintf(&b, "held part of %s %s: %s\n", name, verb, plain(p))
	}
	b.WriteString(writeText("import", d.RuleWriteData, a.resp.Meta.WouldNeed))
	for _, p := range d.NoUndo {
		fmt.Fprintf(&b, "no command undoes: %s\n", plain(p))
	}
	if d.Waits != nil {
		b.WriteString(waitText(*d.Waits) + "\n")
	}
	b.WriteString(strictText(d.Strict))
	return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed, Warnings: a.resp.Meta.Warnings, Text: b.String()}, nil
}

func skipWarnings(skipped []ruleformat.Skip) []string {
	var w []string
	for i, s := range skipped {
		if i == maxSkipWarnings {
			w = append(w, "skipped "+strconv.Itoa(len(skipped)-i)+" more part(s) of the file")
			break
		}
		w = append(w, "skipped "+s.From+": "+s.Why)
	}
	return w
}
