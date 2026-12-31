// Package ruleformat reads files of rules for `zoyya import` and writes
// them for `zoyya export`. Four formats are read: zoyya's own rules.toml,
// Little Snitch's rule group format (.lsrules, JSON), LuLu's export (JSON)
// and OpenSnitch's rule files (JSON). The readers are written from the public descriptions of those
// formats; no code of those programs is used.
//
// A file to import comes from anyone, so every reader is bounded in size
// and in the rules it gives, and every rule it gives is one zoyya can
// create: its fields pass rules.ApplyFields. A rule of another format that
// zoyya cannot hold as it was meant is skipped and named, never widened.
// No platform code.
package ruleformat

import (
	"errors"
	"fmt"
	"maps"
	"sort"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

// The formats Read takes.
const (
	Zoyya      = "zoyya"
	LSRules    = "lsrules"
	LuLu       = "lulu"
	OpenSnitch = "opensnitch"
)

// Formats are the words of --format, in the order help shows them.
var Formats = []string{Zoyya, LSRules, LuLu, OpenSnitch}

var (
	// ErrTooLarge is a file over rules.MaxFileBytes, or one that gives
	// more than rules.MaxRules rules.
	ErrTooLarge = errors.New("too large")
	// ErrFormat is a file that is not of the format named.
	ErrFormat = errors.New("not a file of that format")
)

// Entry is one rule read from a file: the fields of `rule create`, plus
// "off" = "true" for a rule that is switched off. From says where in the
// file it came from.
type Entry struct {
	From   string
	Fields map[string]string
}

// Skip is a part of the file that gives no rule, and why.
type Skip struct {
	From string
	Why  string
}

// Result is what one file gives.
type Result struct {
	Rules   []Entry
	Skipped []Skip
}

// Read reads data in format. A span or end time is judged at now; a rule
// whose end has passed is skipped. A file that gives no rule is an error.
func Read(format string, data []byte, now time.Time) (Result, error) {
	if len(data) > rules.MaxFileBytes {
		return Result{}, fmt.Errorf("the file is larger than %d bytes: %w", rules.MaxFileBytes, ErrTooLarge)
	}
	var b builder
	b.now = now
	var err error
	switch format {
	case Zoyya:
		err = readZoyya(&b, data)
	case LSRules:
		err = readLSRules(&b, data)
	case LuLu:
		err = readLuLu(&b, data)
	case OpenSnitch:
		err = readOpenSnitch(&b, data)
	default:
		return Result{}, fmt.Errorf("format %.32q is not one of zoyya, lsrules, lulu or opensnitch", format)
	}
	if err != nil {
		return Result{}, err
	}
	if len(b.res.Rules) > rules.MaxRules {
		return Result{}, fmt.Errorf("the file gives more than %d rules: %w", rules.MaxRules, ErrTooLarge)
	}
	if len(b.res.Rules) == 0 {
		return Result{}, fmt.Errorf("the file gives no rule Zoyya can take: %w", ErrFormat)
	}
	return b.res, nil
}

// builder collects the rules of one file.
type builder struct {
	now time.Time
	res Result
}

func (b *builder) skip(from, format string, args ...any) {
	b.res.Skipped = append(b.res.Skipped, Skip{From: from, Why: fmt.Sprintf(format, args...)})
}

// add checks fields as `rule create` does and keeps them, or skips them
// with the first fault. It reports whether the list may grow: past
// rules.MaxRules the reader stops, and Read refuses the file.
func (b *builder) add(from string, fields map[string]string) bool {
	f := maps.Clone(fields)
	delete(f, "off")
	r, err := rules.ApplyFields(rules.Rule{}, f, b.now)
	var ve *rules.ValidationError
	switch {
	case errors.As(err, &ve) && len(ve.Faults) > 0:
		b.skip(from, "%s: %s", ve.Faults[0].Field, ve.Faults[0].Msg)
	case err != nil:
		b.skip(from, "the fields do not make a rule")
	case r.Expires.Kind == rules.ExpiresAt && !r.Expires.End.After(b.now):
		b.skip(from, "its end time has passed")
	default:
		b.res.Rules = append(b.res.Rules, Entry{From: from, Fields: fields})
	}
	return len(b.res.Rules) <= rules.MaxRules
}

// readZoyya reads rules.toml, as `zoyya export` writes it.
func readZoyya(b *builder, data []byte) error {
	set, err := rules.Parse(data)
	if err != nil {
		if errors.Is(err, rules.ErrInvalid) {
			return err
		}
		return fmt.Errorf("the file is not a rules file: %w", ErrFormat)
	}
	if set.Mode != "" {
		b.skip("mode", "import takes rules; set the mode with `zoyya config set mode`")
	}
	for i, r := range set.Rules {
		fields := map[string]string{}
		for _, f := range rules.FieldValues(r) {
			fields[f.Name] = f.Value
		}
		if r.Off {
			fields["off"] = "true"
		}
		b.add(fmt.Sprintf("rule %d", i+1), fields)
	}
	return nil
}

// Export writes rs as rules.toml, which Read takes back as format zoyya.
// The origin is not written; ids are, and an import gives each rule a new one.
func Export(rs []rules.Rule) ([]byte, error) {
	set := rules.Set{Rules: make([]rules.Rule, len(rs))}
	for i, r := range rs {
		r.Origin = rules.OriginLocal
		set.Rules[i] = r
	}
	return rules.Marshal(set)
}

// sortedKeys are the keys of m in order, so a file gives the same rules
// in the same order every time.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
