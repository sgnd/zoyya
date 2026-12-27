package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/sgnd/zoyya/internal/rules"
)

// MaxSettingsBytes is the largest config.toml the store reads. The file holds
// a few short keys.
const MaxSettingsBytes = 64 << 10

// The limits of one value.
const (
	maxTextBytes   = 255
	maxListEntries = 256
)

// ErrInvalid is the refusal of a file or value that does not follow the format.
var ErrInvalid = errors.New("invalid config")

// Kind is the shape of a setting's value.
type Kind uint8

// The kinds of setting.
const (
	KindSwitch Kind = iota // on or off
	KindChoice             // one of Choices
	KindSpan               // a span such as 30d, up to MaxSpan
	KindName               // a profile name
	KindText               // a resolver, or off
	KindList               // host names
)

// MaxSpan is the longest retention.
const MaxSpan = rules.MaxExpirySpan

// KeyInfo describes one key of config.toml.
type KeyInfo struct {
	Name    string
	Kind    Kind
	Choices []string // KindChoice only
	Default string   // the value after install; a list key has no entries
}

// keys are the settings of config.toml in the order `config show` prints
// them. mode is not here: it lives only in rules.toml.
var keys = []KeyInfo{
	{Name: "profile", Kind: KindName, Default: "default"},
	{Name: "ask-scope", Kind: KindChoice, Choices: []string{"program", "domain", "host", "port"}, Default: "domain"},
	// The installer asks for these two and writes the answer; off until then.
	{Name: "allow-platform", Kind: KindSwitch, Default: "off"},
	{Name: "allow-installed", Kind: KindSwitch, Default: "off"},
	{Name: "allow-dns", Kind: KindSwitch, Default: "on"},
	{Name: "allow-localhost", Kind: KindSwitch, Default: "on"},
	{Name: "allow-simulators", Kind: KindSwitch, Default: "off"},
	{Name: "make-rules", Kind: KindSwitch, Default: "off"},
	{Name: "unknown-network", Kind: KindChoice, Choices: []string{"ask", "default", "nothing"}, Default: "nothing"},
	{Name: "show-other-users", Kind: KindSwitch, Default: "off"},
	{Name: "agent-read", Kind: KindSwitch, Default: "on"},
	{Name: "retention", Kind: KindSpan, Default: "30d"},
	{Name: "dns.resolver", Kind: KindText, Default: "off"},
	{Name: "dns.fallback", Kind: KindText, Default: "off"},
	{Name: "dns.except", Kind: KindList},
}

// Keys returns the keys of config.toml.
func Keys() []KeyInfo {
	out := make([]KeyInfo, len(keys))
	for i, k := range keys {
		k.Choices = slices.Clone(k.Choices)
		out[i] = k
	}
	return out
}

func keyInfo(name string) (KeyInfo, bool) {
	for _, k := range keys {
		if k.Name == name {
			return k, true
		}
	}
	return KeyInfo{}, false
}

// Value is the value of one setting: Text for every kind but KindList, which
// uses List.
type Value struct {
	Text string
	List []string
}

func (v Value) equal(w Value) bool { return v.Text == w.Text && slices.Equal(v.List, w.List) }

func (v Value) clone() Value { return Value{Text: v.Text, List: slices.Clone(v.List)} }

// Settings are the values of config.toml. The zero value holds every default.
// A Settings is never changed in place: With returns a new one.
type Settings struct {
	vals   map[string]Value // only the keys the file sets
	locked map[string]bool  // keys the managed tier sets
}

// Get returns the value of key, its default when the file does not set it.
func (s Settings) Get(key string) (Value, bool) {
	k, ok := keyInfo(key)
	if !ok {
		return Value{}, false
	}
	if v, ok := s.vals[key]; ok {
		return v.clone(), true
	}
	if k.Kind == KindList {
		return Value{}, true
	}
	return Value{Text: k.Default}, true
}

// IsSet reports whether the file sets key.
func (s Settings) IsSet(key string) bool {
	_, ok := s.vals[key]
	return ok
}

// Locked reports whether the managed tier sets key, so no local write may.
func (s Settings) Locked(key string) bool { return s.locked[key] }

// With returns the settings with key set to v, or an error when the key is
// unknown or the value is not valid for it.
func (s Settings) With(key string, v Value) (Settings, error) {
	k, ok := keyInfo(key)
	if !ok {
		return Settings{}, fmt.Errorf("%w: %s: unknown key", ErrInvalid, key)
	}
	if msg := checkValue(k, v); msg != "" {
		return Settings{}, fmt.Errorf("%w: %s: %s", ErrInvalid, key, msg)
	}
	n := Settings{vals: maps.Clone(s.vals), locked: s.locked}
	if n.vals == nil {
		n.vals = map[string]Value{}
	}
	n.vals[key] = v.clone()
	return n, nil
}

func checkValue(k KeyInfo, v Value) string {
	if k.Kind != KindList && v.List != nil {
		return "takes one value, not a list"
	}
	if k.Kind == KindList && v.Text != "" {
		return "takes a list of names"
	}
	switch k.Kind {
	case KindSwitch:
		if v.Text != "on" && v.Text != "off" {
			return "must be on or off"
		}
	case KindChoice:
		if !slices.Contains(k.Choices, v.Text) {
			return "must be one of " + strings.Join(k.Choices, ", ")
		}
	case KindSpan:
		e, err := rules.ParseExpiry(v.Text)
		if err != nil || e.Kind != rules.ExpiresAfter {
			return "must be a span such as 30d, up to 366d"
		}
	case KindName:
		return checkName(v.Text)
	case KindText:
		return checkText(v.Text)
	case KindList:
		if len(v.List) > maxListEntries {
			return fmt.Sprintf("has more than %d names", maxListEntries)
		}
		for _, n := range v.List {
			if msg := checkHostName(n); msg != "" {
				return fmt.Sprintf("%.64q %s", n, msg)
			}
		}
	}
	return ""
}

func checkName(s string) string {
	if s == "" || len(s) > 64 {
		return "must be 1 to 64 letters, digits, hyphens, underscores or dots"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "must be 1 to 64 letters, digits, hyphens, underscores or dots"
		}
	}
	return ""
}

func checkText(s string) string {
	if s == "" || len(s) > maxTextBytes {
		return fmt.Sprintf("must be 1 to %d bytes", maxTextBytes)
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r == utf8.RuneError {
			return "must not hold spaces or control characters"
		}
	}
	return ""
}

func checkHostName(s string) string {
	if s == "" || len(s) > 253 {
		return "must be a host name of 1 to 253 bytes"
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > 63 {
			return "has an empty label or one longer than 63 bytes"
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "must hold only letters, digits, hyphens and dots"
			}
		}
	}
	return ""
}

// ParseManagedSettings reads the settings of a managed policy, written as
// config.toml is, and returns the keys it sets.
func ParseManagedSettings(data []byte) (map[string]Value, error) {
	s, err := ParseSettings(data)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Value, len(s.vals))
	for k, v := range s.vals {
		out[k] = v.clone()
	}
	return out, nil
}

// ParseSettings reads config.toml. It refuses unknown keys, values of the
// wrong type, and values the key does not take, and says every fault.
func ParseSettings(data []byte) (Settings, error) {
	if len(data) > MaxSettingsBytes {
		return Settings{}, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSettingsBytes)
	}
	if !utf8.Valid(data) {
		return Settings{}, fmt.Errorf("%w: not valid UTF-8", ErrInvalid)
	}
	// The guard of the rule engine, with the limits of a rules file, before
	// the TOML library reads the bytes.
	if err := rules.CheckShape(data); err != nil {
		return Settings{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return Settings{}, fmt.Errorf("%w: line %d: %s", ErrInvalid, pe.Position.Line, pe.Message)
		}
		return Settings{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	flat := map[string]any{}
	var faults []error
	bad := func(key, format string, a ...any) {
		faults = append(faults, fmt.Errorf("%w: %s: %s", ErrInvalid, key, fmt.Sprintf(format, a...)))
	}
	// A key written as "dns.resolver" in quotes and as resolver in [dns] is
	// one key set twice: refused, so map order never picks the value.
	put := func(k string, v any) {
		if _, dup := flat[k]; dup {
			bad(k, "is set more than once")
			return
		}
		flat[k] = v
	}
	for k, v := range raw {
		if k != "dns" {
			put(k, v)
			continue
		}
		t, ok := v.(map[string]any)
		if !ok {
			bad("dns", "must be a table of resolver, fallback and except")
			continue
		}
		for sub, sv := range t {
			put("dns."+sub, sv)
		}
	}
	s := Settings{vals: map[string]Value{}}
	names := slices.Collect(maps.Keys(flat))
	sort.Strings(names)
	for _, name := range names {
		k, ok := keyInfo(name)
		if !ok {
			if name == "format" {
				bad(name, "format 1 has no format key")
			} else {
				bad(name, "unknown key")
			}
			continue
		}
		var v Value
		switch x := flat[name].(type) {
		case string:
			v.Text = x
		case []any:
			v.List = make([]string, 0, len(x))
			for _, e := range x {
				es, ok := e.(string)
				if !ok {
					v.List = nil
					break
				}
				v.List = append(v.List, es)
			}
			if v.List == nil {
				bad(name, "must be a list of names in quotes")
				continue
			}
		default:
			bad(name, "must be text in quotes")
			continue
		}
		if msg := checkValue(k, v); msg != "" {
			bad(name, "%s", msg)
			continue
		}
		s.vals[name] = v
	}
	if len(faults) > 0 {
		return Settings{}, errors.Join(faults...)
	}
	return s, nil
}

// MarshalSettings writes the keys the settings set, in the order of Keys, so
// the same settings always give the same bytes.
func MarshalSettings(s Settings) []byte {
	var b bytes.Buffer
	for _, k := range keys {
		v, ok := s.vals[k.Name]
		if !ok {
			continue
		}
		b.WriteString(k.Name + " = ")
		if k.Kind == KindList {
			b.WriteByte('[')
			for i, e := range v.List {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(quote(e))
			}
			b.WriteString("]\n")
			continue
		}
		b.WriteString(quote(v.Text) + "\n")
	}
	return b.Bytes()
}

// quote writes a TOML basic string. Validation has refused control
// characters, so only the quote and the backslash need an escape.
func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// tightens states, for every key, the changes known to tighten. Every other
// change loosens or has no known direction, and waits for the person: a
// profile can hold anything, a resolver decides where names lead, a scope or
// a network rule changes what an answer covers.
var tightens = map[string]func(old, next Value) bool{
	"profile":          never,
	"ask-scope":        never,
	"allow-platform":   turnedOff,
	"allow-installed":  turnedOff,
	"allow-dns":        never, // off cuts every lookup: as a wide deny, a person's
	"allow-localhost":  never, // off cuts every local connection: a person's
	"allow-simulators": turnedOff,
	"make-rules":       never,
	"unknown-network":  never,
	"show-other-users": turnedOff,
	"agent-read":       turnedOff,
	"retention":        longer,
	"dns.resolver":     never,
	"dns.fallback":     never,
	"dns.except":       never,
}

func never(_, _ Value) bool { return false }

func turnedOff(_, next Value) bool { return next.Text == "off" }

// longer: a longer retention keeps more of the record.
func longer(old, next Value) bool {
	o, err1 := rules.ParseExpiry(old.Text)
	n, err2 := rules.ParseExpiry(next.Text)
	return err1 == nil && err2 == nil && n.Span > o.Span
}

// loosens reports whether a change of key from old to next needs the person:
// every change that is not known to tighten.
func loosens(key string, old, next Value) bool {
	if old.equal(next) {
		return false
	}
	f, ok := tightens[key]
	return !ok || !f(old, next)
}
