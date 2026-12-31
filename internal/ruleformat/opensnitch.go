package ruleformat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"github.com/sgnd/zoyya/internal/rules"
)

// OpenSnitch keeps one JSON object per rule, each in a file of its own. A
// file to import holds one such object, several one after another (as `cat`
// joins the files), or an array of them. Its public documentation says how
// a rule reads and which rule wins:
//
//   - every property a rule names must match (operator type list);
//   - the first deny or reject that matches, or allow with precedence, in the
//     order of the names, wins; else an allow without precedence does.
//
// So a deny wins over every allow without precedence. Zoyya gets that with
// priority, which every deny and every allow with precedence comes in with.
// Between two such rules Zoyya reads the more specific one first, not the
// name: osOvertakes leaves out an allow that would win where it lost.

// osKeys are the keys of one rule this reader knows, osOperatorKeys those of
// an operator. A rule with another key is skipped: that key may narrow it.
// created, updated and nolog change neither what a rule matches nor what it
// does to a connection, so they are not read.
var (
	osKeys = map[string]bool{
		"created": true, "updated": true, "name": true, "description": true, "enabled": true,
		"precedence": true, "nolog": true, "action": true, "duration": true, "operator": true,
	}
	osOperatorKeys = map[string]bool{"type": true, "operand": true, "data": true, "sensitive": true, "list": true}
)

// osProtocols are the protocols by name. A name stands for IPv4 alone; with
// a 6 after it, for IPv6 alone.
var osProtocols = map[string]string{
	"tcp": "tcp", "udp": "udp", "udplite": "136", "sctp": "132", "dccp": "33", "icmp": "icmp",
}

// osPart is one property a rule asks for, as a field of zoyya. family is 4
// or 6 when it also asks for that IP family. The zero part asks for nothing.
type osPart struct {
	fields map[string]string
	family int
}

// osRule is one rule read, before the rules are compared with each other.
type osRule struct {
	from, name string
	folded     string // the name in lower case
	fields     map[string]string
	rule       rules.Rule
	dest       netip.Prefix // of a rule by address
}

func readOpenSnitch(b *builder, data []byte) error {
	raws, err := osObjects(data)
	if err != nil {
		return err
	}
	var read []osRule
	for i, raw := range raws {
		from := fmt.Sprintf("rule %d", i+1)
		name, list, why := osFields(raw)
		if name != "" {
			from += fmt.Sprintf(" (%.64q)", name)
		}
		if why != "" {
			b.skip(from, "%s", why)
			continue
		}
		for j, fields := range list {
			r := osRule{from: from, name: name, folded: strings.ToLower(name), fields: fields}
			if len(list) > 1 {
				r.from = fmt.Sprintf("%s.%d", from, j+1)
			}
			f := maps.Clone(fields)
			delete(f, "off")
			if r.rule, err = rules.ApplyFields(rules.Rule{}, f, b.now); err != nil {
				b.add(r.from, fields) // names the fault
				continue
			}
			r.rule.Off = fields["off"] == "true"
			r.dest = prefixOf(r.rule.IP)
			if read = append(read, r); len(read) > rules.MaxRules {
				return fmt.Errorf("the file gives more than %d rules: %w", rules.MaxRules, ErrTooLarge)
			}
		}
	}
	overtakes := osOvertakes(read)
	for i, r := range read {
		if deny, ok := overtakes[i]; ok {
			b.skip(r.from, "the deny rule %.64q comes before it there, and this allow could win over it here", deny)
			continue
		}
		b.add(r.from, r.fields)
	}
	return nil
}

// osObjects splits data into the objects of its rules.
func osObjects(data []byte) ([]map[string]json.RawMessage, error) {
	var list []map[string]json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		err := decodeJSON(data, &list)
		return list, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var m map[string]json.RawMessage
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			return list, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the file is not JSON of this format: %w", ErrFormat)
		}
		list = append(list, m)
	}
}

// osFields reads one rule: the fields of each rule it gives. why says why it
// gives none.
func osFields(raw map[string]json.RawMessage) (name string, list []map[string]string, why string) {
	// The name first, so that every message can give it.
	name, _ = textOf(raw["name"])
	for _, k := range sortedKeys(raw) {
		if !osKeys[k] {
			return name, nil, fmt.Sprintf("key %.64q is not known", k)
		}
	}
	if name == "" {
		return "", nil, "it has no name"
	}
	base := map[string]string{"direction": "outgoing"}

	action, _ := textOf(raw["action"])
	switch action {
	case "allow":
		base["action"] = "allow"
	case "deny", "reject":
		base["action"], base["priority"] = "deny", "true"
	default:
		return name, nil, fmt.Sprintf("action %.32q is not known", action)
	}
	if d, _ := textOf(raw["duration"]); d != "always" {
		return name, nil, fmt.Sprintf("duration %.32q: only a rule for always is read", d)
	}
	enabled, ok := osBool(raw, "enabled")
	if _, there := raw["enabled"]; !ok || !there {
		return name, nil, "enabled is not true or false"
	}
	if !enabled {
		base["off"] = "true"
	}
	first, ok := osBool(raw, "precedence")
	if !ok {
		return name, nil, "precedence is not true or false"
	}
	if first {
		base["priority"] = "true"
	}
	note := name
	if d, _ := textOf(raw["description"]); d != "" {
		note += ": " + d
	}
	base["note"] = osNote(note)

	parts, why := osOperator(raw["operator"])
	if why != "" {
		return name, nil, why
	}
	list, why = osCombine(base, parts)
	return name, list, why
}

// osBool reads a key that is true or false; one that is not there is false.
func osBool(raw map[string]json.RawMessage, key string) (v, ok bool) {
	r, there := raw[key]
	if !there {
		return false, true
	}
	switch string(bytes.TrimSpace(r)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// maxOSNote is the most bytes of a name and description a note keeps. A
// note decides nothing, so a long one is cut, not a reason to skip a rule.
const maxOSNote = 512

func osNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxOSNote {
		s = strings.ToValidUTF8(s[:maxOSNote], "")
	}
	return s
}

// osOperator reads the operator of a rule: for each property it names, the
// parts of which one must match.
func osOperator(raw json.RawMessage) ([][]osPart, string) {
	op, why := osObject(raw)
	if why != "" {
		return nil, why
	}
	items := []map[string]json.RawMessage{op}
	if kind, _ := textOf(op["type"]); kind == "list" {
		if operand, _ := textOf(op["operand"]); operand != "list" {
			return nil, fmt.Sprintf("operand %.64q of a list is not known", operand)
		}
		if d, ok := op["data"]; ok && !isUnset(d) {
			return nil, "a list with data is not read"
		}
		var list []json.RawMessage
		if json.Unmarshal(op["list"], &list) != nil || len(list) == 0 {
			return nil, "its list is empty or not a list"
		}
		items = items[:0]
		for _, l := range list {
			item, why := osObject(l)
			if why != "" {
				return nil, why
			}
			items = append(items, item)
		}
	}
	var all [][]osPart
	seen := map[string]bool{}
	for _, item := range items {
		operand, parts, why := osProperty(item)
		if why != "" {
			return nil, why
		}
		if seen[operand] {
			return nil, fmt.Sprintf("it names %.64q twice", operand)
		}
		seen[operand] = true
		all = append(all, parts)
	}
	return all, ""
}

func osObject(raw json.RawMessage) (map[string]json.RawMessage, string) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, "its operator is not an object"
	}
	for _, k := range sortedKeys(m) {
		if !osOperatorKeys[k] {
			return nil, fmt.Sprintf("key %.64q of its operator is not known", k)
		}
	}
	return m, ""
}

// osProperty reads one property: a value to compare with (simple), a
// regular expression or a network.
func osProperty(op map[string]json.RawMessage) (operand string, parts []osPart, why string) {
	kind, _ := textOf(op["type"])
	operand, _ = textOf(op["operand"])
	data, _ := textOf(op["data"])
	sensitive, ok := osBool(op, "sensitive")
	if !ok {
		return operand, nil, "sensitive is not true or false"
	}
	if l := string(bytes.TrimSpace(op["list"])); l != "" && l != "null" && l != "[]" {
		return operand, nil, "a list inside another property is not read"
	}
	if kind == "simple" && operand == "true" {
		return operand, []osPart{{}}, ""
	}
	// An empty value would clear the field, and match everything.
	if data == "" {
		return operand, nil, fmt.Sprintf("%.64q has no data", operand)
	}
	var values []string
	switch {
	case kind == "simple":
		values = []string{data}
	case kind == "network" && operand == "dest.network":
		p, err := netip.ParsePrefix(data)
		if err != nil {
			return operand, nil, fmt.Sprintf("network %.64q is not an address range", data)
		}
		return operand, []osPart{{fields: map[string]string{"ip": p.Masked().String()}}}, ""
	case kind == "regexp":
		if operand == "dest.host" && sensitive {
			break
		}
		if values = literals(data); values != nil {
			break
		}
		if operand != "dest.host" {
			return operand, nil, fmt.Sprintf("%.64q by a regular expression that is not a plain list, ^(a|b)$", operand)
		}
		// It is compiled alone first: inside a group a pattern that is not
		// valid by itself could turn into a valid one that means more.
		if _, err := regexp.Compile(data); err != nil {
			return operand, nil, "its regular expression is not valid"
		}
		// There it matches anywhere in the name, here the whole of it.
		return operand, []osPart{{fields: map[string]string{"host": ".*(?:" + data + ").*", "match": "regex"}}}, ""
	default:
		return operand, nil, fmt.Sprintf("type %.32q of %.64q is not read", kind, operand)
	}
	if operand == "dest.host" && sensitive {
		return operand, nil, "it tells upper from lower case in a host name, which Zoyya does not"
	}
	for _, v := range values {
		p, why := osValue(operand, v)
		if why != "" {
			return operand, nil, why
		}
		parts = append(parts, p)
	}
	return operand, parts, ""
}

// osValue is one value of a property as a field. Each case refuses the
// words that mean "any" to a field of zoyya.
func osValue(operand, v string) (osPart, string) {
	one := func(field string) osPart { return osPart{fields: map[string]string{field: v}} }
	switch operand {
	case "process.path":
		if !strings.HasPrefix(v, "/") {
			return osPart{}, fmt.Sprintf("program %.64q is not a full path", v)
		}
		return one("program"), ""
	case "user.id":
		return one("account"), ""
	case "dest.ip":
		if _, err := netip.ParseAddr(v); err != nil {
			return osPart{}, fmt.Sprintf("%.64q is not an address", v)
		}
		return one("ip"), ""
	case "dest.host":
		if v == "*" {
			return osPart{}, `host "*" is not a name`
		}
		return osPart{fields: map[string]string{"host": v, "match": "exact"}}, ""
	case "dest.port":
		if strings.Trim(v, "0123456789") != "" {
			return osPart{}, fmt.Sprintf("port %.32q is not a number", v)
		}
		return one("port"), ""
	case "protocol":
		name, six := strings.CutSuffix(strings.ToLower(v), "6")
		number, ok := osProtocols[name]
		if !ok {
			return osPart{}, fmt.Sprintf("protocol %.32q is not known", v)
		}
		if !six {
			return osPart{fields: map[string]string{"protocol": number}, family: 4}, ""
		}
		if name == "icmp" {
			number = "58"
		}
		return osPart{fields: map[string]string{"protocol": number}, family: 6}, ""
	}
	return osPart{}, fmt.Sprintf("Zoyya rules do not read %.64q", operand)
}

// literals are the values of a regular expression that is only a list of
// plain texts, ^a$ or ^(a|b)$; nil for any other.
func literals(re string) []string {
	s, start := strings.CutPrefix(re, "^")
	s, end := strings.CutSuffix(s, "$")
	if !start || !end {
		return nil
	}
	values := []string{s}
	if in, ok := strings.CutPrefix(s, "("); ok {
		if in, ok = strings.CutSuffix(in, ")"); !ok {
			return nil
		}
		values = strings.Split(in, "|")
	}
	for i, v := range values {
		plain := strings.ReplaceAll(v, `\.`, ".")
		if plain == "" || regexp.QuoteMeta(plain) != v {
			return nil
		}
		values[i] = plain
	}
	return values
}

// osCombine gives one rule for each choice of one part per property.
func osCombine(base map[string]string, parts [][]osPart) ([]map[string]string, string) {
	list := []osPart{{fields: base}}
	for _, choice := range parts {
		if len(list)*len(choice) > rules.MaxRules {
			return nil, fmt.Sprintf("it stands for more than %d rules", rules.MaxRules)
		}
		next := make([]osPart, 0, len(list)*len(choice))
		for _, have := range list {
			for _, p := range choice {
				f := maps.Clone(have.fields)
				for k, v := range p.fields {
					if _, twice := f[k]; twice {
						return nil, "it names more than one " + k
					}
					f[k] = v
				}
				next = append(next, osPart{fields: f, family: max(have.family, p.family)})
			}
		}
		list = next
	}
	out := make([]map[string]string, 0, len(list))
	for _, p := range list {
		if why := osFamily(p); why != "" {
			return nil, why
		}
		out = append(out, p.fields)
	}
	return out, ""
}

// osFamily holds a rule to the IP family its protocol stands for. A zoyya
// protocol is of both, so without this the rule would match more.
func osFamily(p osPart) string {
	if p.family == 0 {
		return ""
	}
	if _, ok := p.fields["host"]; ok {
		return fmt.Sprintf("its protocol is of IPv%d alone, and a Zoyya rule by host is of both", p.family)
	}
	ip, ok := p.fields["ip"]
	if !ok {
		p.fields["ip"] = "0.0.0.0/0"
		if p.family == 6 {
			p.fields["ip"] = "::/0"
		}
		return ""
	}
	if prefixOf(ip).Addr().Is4() != (p.family == 4) {
		return "its protocol and its address are of two IP versions, so it matches nothing"
	}
	return ""
}

// prefixOf is an address or range as a range; the zero Prefix for none.
func prefixOf(s string) netip.Prefix {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// osOvertakes finds the allow rules with priority that would win here over a
// deny that wins over them there, by the order of names: the index of each,
// with the name of such a deny.
func osOvertakes(read []osRule) map[int]string {
	var on []int // the rules that are on
	var set rules.Set
	for i, r := range read {
		if !r.rule.Off {
			on = append(on, i)
			set.Rules = append(set.Rules, r.rule)
		}
	}
	// place is where each rule stands in the order Zoyya reads them. Without
	// it (more patterns than a set may hold) every deny counts as overtaken.
	place := make([]int, len(read))
	m, err := rules.NewMatcher(set)
	if err == nil {
		for p, ref := range m.Ordered() {
			place[on[ref.Number-1]] = p
		}
	}
	out := map[int]string{}
	for _, a := range on {
		if read[a].rule.Action != rules.ActionAllow || !read[a].rule.Priority {
			continue
		}
		for _, d := range on {
			if read[d].rule.Action != rules.ActionDeny || err == nil && place[d] < place[a] {
				continue
			}
			if comesFirst(&read[d], &read[a]) && !apart(&read[a], &read[d]) {
				out[a] = read[d].name
				break
			}
		}
	}
	return out
}

// comesFirst reports whether a may come before b by name. Whether case
// counts in that order is not documented, so either way is enough.
func comesFirst(a, b *osRule) bool { return a.name <= b.name || a.folded <= b.folded }

// apart reports whether no connection matches both rules.
func apart(a, b *osRule) bool {
	x, y := &a.rule, &b.rule
	switch {
	case x.Program != "" && y.Program != "" && x.Program != y.Program:
		return true
	case !x.Port.IsAny() && !y.Port.IsAny() && x.Port != y.Port: // each is one port
		return true
	case x.Protocol.Set && y.Protocol.Set && x.Protocol.Number != y.Protocol.Number &&
		x.Protocol.Number != rules.ProtocolICMP && y.Protocol.Number != rules.ProtocolICMP: // icmp is both versions
		return true
	case a.dest.IsValid() && b.dest.IsValid() && !a.dest.Overlaps(b.dest):
		return true
	}
	return x.Host != "" && y.Host != "" && x.Match == rules.MatchExact && y.Match == rules.MatchExact &&
		!strings.EqualFold(x.Host, y.Host)
}
