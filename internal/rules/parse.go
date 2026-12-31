package rules

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

// Parse reads a rules file. Every rule it returns is valid and comes from the
// person (OriginLocal). The faults of the rules come together in one
// ValidationError; a syntax error or a limit stops at the first.
func Parse(data []byte) (Set, error) { return ParseAs(data, OriginLocal) }

// ParseAs reads a rules file and marks every rule with the origin.
func ParseAs(data []byte, origin Origin) (Set, error) {
	if origin > OriginManaged {
		return Set{}, fmt.Errorf("rules: unknown origin %d", origin)
	}
	if len(data) > MaxFileBytes {
		return Set{}, &LimitError{Msg: fmt.Sprintf("the rules file is larger than %d bytes", MaxFileBytes)}
	}
	if !utf8.Valid(data) {
		return Set{}, &SyntaxError{Msg: "the file is not valid UTF-8"}
	}
	if err := checkShape(data); err != nil {
		return Set{}, err
	}
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return Set{}, &SyntaxError{Line: pe.Position.Line, Msg: pe.Message}
		}
		return Set{}, &SyntaxError{Msg: err.Error()}
	}

	var f faultList
	set := Set{}

	if v, ok := raw["mode"]; ok {
		if s, ok := v.(string); !ok {
			f.add(0, "mode", "must be text, not %s", typeName(v))
		} else if m := Mode(s); !m.valid() || m == "" {
			f.add(0, "mode", "must be silent-allow, silent-deny, ask or block-all")
		} else {
			set.Mode = m
		}
	}

	var tables []map[string]any
	if v, ok := raw["rule"]; ok {
		var shape bool
		tables, shape = ruleTables(v)
		if !shape {
			f.add(0, "rule", "must be a list of rules: write each one as [[rule]]")
		}
	}
	if len(tables) > MaxRules {
		return Set{}, &LimitError{Msg: fmt.Sprintf("more than %d rules", MaxRules)}
	}

	var unknown []string
	for k := range raw {
		if k != "mode" && k != "rule" {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		f.add(0, k, "unknown field")
	}

	skip := make([]bool, len(tables))
	for i, t := range tables {
		rule, ok := readRule(i+1, t, &f)
		rule.Origin = origin
		set.Rules = append(set.Rules, rule)
		skip[i] = !ok
	}
	validateSet(set, &f, func(i int) bool { return skip[i] })
	if err := f.err(); err != nil {
		return Set{}, err
	}
	return set, nil
}

// ruleTables turns the value of the rule key into a list of tables.
func ruleTables(v any) ([]map[string]any, bool) {
	switch t := v.(type) {
	case []map[string]any:
		return t, true
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, e := range t {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	}
	return nil, false
}

func typeName(v any) string {
	switch v.(type) {
	case string:
		return "text"
	case int64, float64:
		return "a number"
	case bool:
		return "true or false"
	case time.Time:
		return "a date"
	case []any, []map[string]any:
		return "a list"
	case map[string]any:
		return "a table"
	}
	return "something else"
}

// ruleReader converts the values of one [[rule]] table, field by field, and
// names each fault with the field.
type ruleReader struct {
	t   map[string]any
	num int
	f   *faultList
	bad bool
}

func (rr *ruleReader) fail(field, format string, args ...any) {
	rr.bad = true
	rr.f.add(rr.num, field, format, args...)
}

// text reads a text value. A key that is there and empty is a fault: leave the
// key out instead.
func (rr *ruleReader) text(key string, allowEmpty bool) string {
	v, ok := rr.t[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		rr.fail(key, "must be text, not %s", typeName(v))
		return ""
	}
	if s == "" && !allowEmpty {
		rr.fail(key, "is empty: leave it out")
		return ""
	}
	return s
}

func (rr *ruleReader) flag(key string) (value, present bool) {
	v, ok := rr.t[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	if !ok {
		rr.fail(key, "must be true or false, not %s", typeName(v))
		return false, false
	}
	return b, true
}

// enum reads a text value that must be one of names and returns its index.
// An absent key gives 0, the default. A name that is empty is not accepted.
func (rr *ruleReader) enum(key string, names []string, usage string) uint8 {
	s := rr.text(key, false)
	if s == "" {
		return 0
	}
	for i, n := range names {
		if n == s && n != "" {
			return uint8(i)
		}
	}
	rr.fail(key, "must be %s", usage)
	return 0
}

// readRule converts one table to a rule. ok is false when a field could not
// be read; the faults are in f.
func readRule(num int, t map[string]any, f *faultList) (Rule, bool) {
	rr := &ruleReader{t: t, num: num, f: f}
	var r Rule

	r.ID = rr.text("id", false)
	r.Program = rr.text("program", false)
	r.Group = rr.text("group", false)
	r.Via = rr.text("via", false)
	r.Children, _ = rr.flag("children")
	r.Identity = rr.text("identity", false)
	r.Signed, _ = rr.flag("signed")
	r.Owner = Owner(rr.enum("owner", ownerNames[:], "me, system or anyone"))
	if v, ok := t["account"].(int64); ok { // account = 1000, as well as "1000"
		r.Account = strconv.FormatInt(v, 10)
	} else {
		r.Account = rr.text("account", false)
	}
	r.Direction = Direction(rr.enum("direction", directionNames[:], "out, in or any"))
	r.Host = rr.text("host", false)
	r.Match = HostMatch(rr.enum("match", matchNames[:], "domain, exact, glob or regex"))
	r.IP = rr.text("ip", false)
	r.Net = NetClass(rr.enum("net", netNames[:], "dns, local, broadcast, multicast or bonjour"))
	r.Filter = rr.text("filter", false)
	if v, ok := t["port"]; ok {
		var msg string
		if r.Port, msg = readPort(v); msg != "" {
			rr.fail("port", "%s", msg)
		}
	}
	if v, ok := t["protocol"]; ok {
		var msg string
		if r.Protocol, msg = readProtocol(v); msg != "" {
			rr.fail("protocol", "%s", msg)
		}
	}
	action := Action(rr.enum("action", actionNames[:], "allow, deny, ask, hide or notify"))
	if _, present := t["action"]; present {
		r.Action = action
	} else {
		rr.fail("action", "required: allow, deny, ask, hide or notify")
	}
	if s := rr.text("expires", false); s != "" {
		e, err := ParseExpiry(s)
		if err != nil {
			rr.fail("expires", "%v", err)
		}
		r.Expires = e
	}
	if on, present := rr.flag("enabled"); present {
		r.Off = !on
	}
	r.Priority, _ = rr.flag("priority")
	r.Protected, _ = rr.flag("protected")
	r.Profile = rr.text("profile", false)
	r.Note = rr.text("note", true)

	known := map[string]bool{
		"id": true, "program": true, "group": true, "via": true, "children": true, "identity": true, "signed": true,
		"owner": true, "account": true, "direction": true, "host": true, "match": true, "ip": true, "net": true,
		"filter": true, "port": true, "protocol": true, "action": true, "expires": true, "enabled": true,
		"priority": true, "protected": true, "profile": true, "note": true,
	}
	var unknown []string
	for k := range t {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		rr.fail(k, "unknown field")
	}
	return r, !rr.bad
}

const portUsage = `a port must be a number or a range such as "8000-8100"`

func readPort(v any) (Port, string) {
	switch t := v.(type) {
	case int64:
		if t < 1 || t > 65535 {
			return Port{}, "a port is 1 to 65535"
		}
		return Port{Lo: uint16(t), Hi: uint16(t)}, ""
	case string:
		if t == "any" {
			return Port{}, ""
		}
		lo, hi, isRange := strings.Cut(t, "-")
		first, ok := parsePortNumber(lo)
		if !ok {
			return Port{}, fmt.Sprintf("%q is not a port number or range", t)
		}
		if first < 1 || first > 65535 {
			return Port{}, "a port is 1 to 65535"
		}
		if !isRange {
			return Port{Lo: uint16(first), Hi: uint16(first)}, ""
		}
		last, ok := parsePortNumber(hi)
		if !ok {
			return Port{}, fmt.Sprintf("%q is not a port number or range", t)
		}
		if last < 1 || last > 65535 {
			return Port{}, "a port is 1 to 65535"
		}
		if first > last {
			return Port{}, "the start of a range must not be above its end"
		}
		return Port{Lo: uint16(first), Hi: uint16(last)}, ""
	}
	return Port{}, portUsage
}

func parsePortNumber(s string) (uint64, bool) {
	if s == "" || len(s) > 6 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return n, err == nil
}

func readProtocol(v any) (Protocol, string) {
	const names = "tcp, udp, icmp, any or a number from 0 to 255"
	switch t := v.(type) {
	case int64:
		if t < 0 || t > 255 {
			return Protocol{}, "a protocol number is 0 to 255"
		}
		return Protocol{Set: true, Number: uint8(t)}, ""
	case string:
		switch t {
		case "any":
			return Protocol{}, ""
		case "tcp":
			return Protocol{Set: true, Number: ProtocolTCP}, ""
		case "udp":
			return Protocol{Set: true, Number: ProtocolUDP}, ""
		case "icmp":
			return Protocol{Set: true, Number: ProtocolICMP}, ""
		}
		if n, ok := parsePortNumber(t); ok {
			if n > 255 {
				return Protocol{}, "a protocol number is 0 to 255"
			}
			return Protocol{Set: true, Number: uint8(n)}, ""
		}
		return Protocol{}, "must be " + names
	}
	return Protocol{}, "must be a name or a number (" + names + ")"
}

// CheckShape is the guard Parse runs before the TOML library reads a file:
// the limits of checkShape. Every other TOML file of zoyya runs it too, so it
// has the same bounds as a rules file. Its error is a LimitError.
func CheckShape(data []byte) error { return checkShape(data) }

// keyPath is the size of a TOML key path: its parts and its bytes as written.
type keyPath struct{ parts, size int }

func (p keyPath) add(q keyPath) keyPath { return keyPath{p.parts + q.parts, p.size + q.size} }

// checkShape refuses a file that would make the TOML library do far more work
// than a rules file ever needs, before the library reads it. It walks the file
// the way the library lexes it (strings, comments, table names, keys, arrays
// and inline tables) and holds two limits:
//
//   - arrays and inline tables nest at most maxNesting deep, because the
//     library recurses on them;
//   - a key, counted with its table and the inline tables it sits in, has at
//     most maxNesting parts and maxKeyBytes bytes, and so has a table name,
//     because the library stores that whole path for every key and for every
//     table a dotted key implies.
//
// With both, the work of reading a file grows in step with its size.
func checkShape(data []byte) error {
	const (
		code = iota
		comment
		basic
		literal
		mlBasic
		mlLiteral
	)
	var (
		state  = code
		table  keyPath   // the path of the last table name
		frames []keyPath // the path inside each open array or inline table
		header bool      // reading a table name
		// The key being read: its dots and bytes since the last separator, and
		// that separator. A key ends at "=", a table name at "]".
		dots, size int
		after      byte    = '\n'
		last       keyPath // the key before the last "="
	)
	fail := func(i int, format string, args ...any) error {
		line := 1 + bytes.Count(data[:i], []byte{'\n'})
		return &LimitError{Line: line, Msg: fmt.Sprintf(format, args...)}
	}
	tooLong := func(i int, p keyPath, what string) error {
		switch {
		case p.parts > maxNesting:
			return fail(i, "%s has more than %d parts", what, maxNesting)
		case p.size > maxKeyBytes:
			return fail(i, "%s is longer than %d bytes", what, maxKeyBytes)
		}
		return nil
	}
	cut := func(c byte) { dots, size, after = 0, 0, c }
	here := func() keyPath { return keyPath{parts: dots + 1, size: size} }
	inside := func() keyPath {
		if len(frames) > 0 {
			return frames[len(frames)-1]
		}
		return table
	}
	// A bracket right after "=" opens the value of the key before it. Any
	// other bracket in a value opens an element of the array around it.
	isValue := func() bool { return after == '=' && dots == 0 && size == 0 }
	open := func(i int) error {
		p := inside()
		if isValue() {
			p = p.add(last)
		}
		frames = append(frames, p)
		if len(frames) > maxNesting {
			return fail(i, "brackets nest deeper than %d levels", maxNesting)
		}
		return nil
	}

	for i := 0; i < len(data); i++ {
		c := data[i]
		switch state {
		case code:
			switch c {
			case ' ', '\t', '\r':
			case '\n':
				cut('\n')
			case '#':
				state = comment
			case '.':
				dots++
				size++
			case '=':
				last = here()
				if err := tooLong(i, inside().add(last), "a key, counted with its table,"); err != nil {
					return err
				}
				cut('=')
			case ',':
				cut(',')
			case '{':
				if err := open(i); err != nil {
					return err
				}
				cut('{')
			case '[':
				// Outside every array and inline table, a bracket that is not a
				// value starts a table name, [name] or [[name]].
				if len(frames) == 0 && !header && !isValue() {
					header = true
					if i+1 < len(data) && data[i+1] == '[' {
						i++
					}
				} else if err := open(i); err != nil {
					return err
				}
				cut('[')
			case ']', '}':
				switch {
				case len(frames) > 0:
					frames = frames[:len(frames)-1]
				case header && c == ']':
					header = false
					table = here()
					if err := tooLong(i, table, "a table name"); err != nil {
						return err
					}
				}
				cut(c)
			case '"':
				size++
				if i+2 < len(data) && data[i+1] == '"' && data[i+2] == '"' {
					state = mlBasic
					i += 2
				} else {
					state = basic
				}
			case '\'':
				size++
				if i+2 < len(data) && data[i+1] == '\'' && data[i+2] == '\'' {
					state = mlLiteral
					i += 2
				} else {
					state = literal
				}
			default:
				size++
			}
		case comment:
			if c == '\n' {
				state = code
				cut('\n')
			}
		case basic:
			size++
			switch c {
			case '\\':
				size++
				i++
			case '"':
				state = code
			case '\n':
				state = code
				cut('\n')
			}
		case literal:
			size++
			switch c {
			case '\'':
				state = code
			case '\n':
				state = code
				cut('\n')
			}
		case mlBasic:
			switch {
			case c == '\\':
				i++
			case c == '"' && i+2 < len(data) && data[i+1] == '"' && data[i+2] == '"':
				state = code
				i = skipExtraQuotes(data, i+2, '"')
			}
		case mlLiteral:
			if c == '\'' && i+2 < len(data) && data[i+1] == '\'' && data[i+2] == '\'' {
				state = code
				i = skipExtraQuotes(data, i+2, '\'')
			}
		}
	}
	return nil
}

// skipExtraQuotes returns the position of the last quote of a multi-line
// string that closes at data[end]. TOML lets such a string end with up to two
// quotes of its own before the closing three, so the guard takes them in too.
func skipExtraQuotes(data []byte, end int, quote byte) int {
	for k := 0; k < 2 && end+1 < len(data) && data[end+1] == quote; k++ {
		end++
	}
	return end
}
