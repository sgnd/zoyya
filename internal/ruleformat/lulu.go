package ruleformat

import (
	"encoding/json"
	"fmt"
)

// LuLu's export is one JSON object: each key names a program (its path),
// and its value is the list of that program's rules. A rule has the keys
// read below; the others (key, uuid, name, type, pid and the like) only
// describe it and are not read. action 0 blocks, 1 allows.

func readLuLu(b *builder, data []byte) error {
	var f map[string]json.RawMessage
	if err := decodeJSON(data, &f); err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("the file is not a LuLu export: %w", ErrFormat)
	}
	for _, program := range sortedKeys(f) {
		var list []map[string]json.RawMessage
		if json.Unmarshal(f[program], &list) != nil {
			b.skip(fmt.Sprintf("%.256s", program), "not a list of rules")
			continue
		}
		for i, raw := range list {
			from := fmt.Sprintf("%.256s rule %d", program, i+1)
			fields, why := luluRule(program, raw)
			if why != "" {
				b.skip(from, "%s", why)
				continue
			}
			if !b.add(from, fields) {
				return nil
			}
		}
	}
	return nil
}

// luluRule reads one rule of program. why says why it gives none.
func luluRule(program string, raw map[string]json.RawMessage) (map[string]string, string) {
	text := func(key string) (string, string) {
		v, ok := raw[key]
		if !ok || string(v) == "null" {
			return "", ""
		}
		s, ok := textOf(v)
		if !ok {
			return "", key + " is not a text"
		}
		return s, ""
	}
	// Keys that narrow a rule in a way zoyya does not read: the rule is
	// skipped, not widened.
	if v, ok := raw["expiration"]; ok && !isUnset(v) {
		return nil, "it ends at a time; zoyya does not read it"
	}
	if v, ok := raw["scope"]; ok && !isUnset(v) {
		return nil, "scope " + shown(v) + " is not known"
	}
	fields := map[string]string{}

	action, why := text("action")
	switch {
	case why != "":
		return nil, why
	case action == "0":
		fields["action"] = "deny"
	case action == "1":
		fields["action"] = "allow"
	default:
		return nil, "action " + shown(raw["action"]) + " is not known"
	}

	path, why := text("path")
	if why != "" {
		return nil, why
	}
	if path == "" {
		path = program
	}
	if path != "*" && path != "" {
		fields["program"] = path
	}

	addr, why := text("endpointAddr")
	if why != "" {
		return nil, why
	}
	var regex bool
	if v, ok := raw["isEndpointAddrRegex"]; ok && string(v) != "null" {
		if json.Unmarshal(v, &regex) != nil {
			return nil, "isEndpointAddrRegex is not true or false"
		}
	}
	switch {
	case addr == "" && regex:
		return nil, "endpointAddr is empty"
	case addr == "" || addr == "*" && !regex:
	case regex:
		fields["host"], fields["match"] = addr, "regex"
	case isAddress(addr):
		fields["ip"] = addr
	default:
		fields["host"], fields["match"] = addr, "exact"
	}

	port, why := text("endpointPort")
	if why != "" {
		return nil, why
	}
	if port != "" && port != "*" {
		fields["port"] = port
	}
	return fields, ""
}
