package ruleformat

import (
	"encoding/json"
	"fmt"
	"maps"
)

// lsFile is the top of a Little Snitch rule group file. Keys of the file
// that hold no rule (name, description) are not read.
type lsFile struct {
	Rules         []map[string]json.RawMessage `json:"rules"`
	DeniedDomains json.RawMessage              `json:"denied-remote-domains"`
	DeniedHosts   json.RawMessage              `json:"denied-remote-hosts"`
	DeniedAddrs   json.RawMessage              `json:"denied-remote-addresses"`
	DeniedNotes   json.RawMessage              `json:"denied-remote-notes"`
}

// lsRemote maps the words of the key remote to the net classes of zoyya.
// "any" sets nothing.
var lsRemote = map[string]string{
	"local-net": "local", "multicast": "multicast", "broadcast": "broadcast",
	"bonjour": "bonjour", "dns-servers": "dns",
}

// lsKeys are the keys of one rule this reader knows. A rule with another
// key is skipped: that key may narrow the rule, and dropping it would widen.
var lsKeys = map[string]bool{
	"action": true, "process": true, "via": true, "remote": true, "remote-domains": true,
	"remote-hosts": true, "remote-addresses": true, "direction": true, "priority": true,
	"disabled": true, "ports": true, "protocol": true, "notes": true, "owner": true,
}

func readLSRules(b *builder, data []byte) error {
	var f lsFile
	if err := decodeJSON(data, &f); err != nil {
		return err
	}
	for i, raw := range f.Rules {
		from := fmt.Sprintf("rule %d", i+1)
		base, dests, why := lsRule(raw)
		if why != "" {
			b.skip(from, "%s", why)
			continue
		}
		if !b.addAll(from, base, dests) {
			return nil
		}
	}
	var note string
	if f.DeniedNotes != nil {
		n, ok := textOf(f.DeniedNotes)
		if !ok {
			b.skip("denied-remote-notes", "not a text")
		}
		note = n
	}
	base := map[string]string{"action": "deny", "direction": "outgoing"}
	if note != "" {
		base["note"] = note
	}
	for _, d := range []struct {
		key string
		raw json.RawMessage
		set func(string) map[string]string
	}{
		{"denied-remote-domains", f.DeniedDomains, func(v string) map[string]string { return map[string]string{"host": v} }},
		{"denied-remote-hosts", f.DeniedHosts, func(v string) map[string]string { return map[string]string{"host": v, "match": "exact"} }},
		{"denied-remote-addresses", f.DeniedAddrs, func(v string) map[string]string { return map[string]string{"ip": v} }},
	} {
		if d.raw == nil {
			continue
		}
		values, ok := listOf(d.raw)
		if !ok {
			b.skip(d.key, "not a text or a list of texts, or empty")
			continue
		}
		dests := make([]map[string]string, 0, len(values))
		for _, v := range values {
			dests = append(dests, d.set(v))
		}
		if !b.addAll(d.key, base, dests) {
			return nil
		}
	}
	return nil
}

// addAll adds one rule per destination, each base plus the destination.
// No destination means one rule of base alone.
func (b *builder) addAll(from string, base map[string]string, dests []map[string]string) bool {
	if len(dests) == 0 {
		return b.add(from, base)
	}
	for j, d := range dests {
		fields := maps.Clone(base)
		maps.Copy(fields, d)
		name := from
		if len(dests) > 1 {
			name = fmt.Sprintf("%s.%d", from, j+1)
		}
		if !b.add(name, fields) {
			return false
		}
	}
	return true
}

// lsRule reads one rule: the fields every rule it gives shares, and one
// destination per remote host, domain or address. why says why the rule
// gives none.
func lsRule(raw map[string]json.RawMessage) (base map[string]string, dests []map[string]string, why string) {
	for _, k := range sortedKeys(raw) {
		if !lsKeys[k] {
			return nil, nil, fmt.Sprintf("key %.64q is not known", k)
		}
	}
	text := func(key string) (string, bool, string) {
		v, ok := raw[key]
		if !ok {
			return "", false, ""
		}
		s, ok := textOf(v)
		if !ok {
			return "", true, key + " is not a text"
		}
		return s, true, ""
	}
	base = map[string]string{"direction": "outgoing"}

	action, _, why := text("action")
	switch {
	case why != "":
		return nil, nil, why
	case action == "allow" || action == "deny" || action == "ask":
		base["action"] = action
	default:
		return nil, nil, fmt.Sprintf("action %.32q is not known", action)
	}

	process, ok, why := text("process")
	switch {
	case why != "":
		return nil, nil, why
	case !ok:
		return nil, nil, "it names no process"
	case process != "any":
		base["program"] = process
	}

	if dir, _, why := text("direction"); why != "" {
		return nil, nil, why
	} else if dir == "incoming" {
		return nil, nil, "incoming connections: Coming soon"
	} else if dir != "" && dir != "outgoing" {
		return nil, nil, fmt.Sprintf("direction %.32q is not known", dir)
	}

	for _, s := range []struct{ key, field, unset string }{
		{"via", "via", ""}, {"ports", "port", "any"}, {"protocol", "protocol", "any"}, {"notes", "note", ""},
	} {
		v, _, why := text(s.key)
		if why != "" {
			return nil, nil, why
		}
		if v != "" && v != s.unset {
			base[s.field] = v
		}
	}

	if owner, _, why := text("owner"); why != "" {
		return nil, nil, why
	} else if owner == "me" {
		base["owner"] = "me"
	} else if owner != "" && owner != "any" {
		return nil, nil, fmt.Sprintf("owner %.32q is not known", owner)
	}

	if p, _, why := text("priority"); why != "" {
		return nil, nil, why
	} else if p == "high" {
		base["priority"] = "true"
	} else if p != "" && p != "regular" {
		return nil, nil, fmt.Sprintf("priority %.32q is not known", p)
	}

	if v, ok := raw["disabled"]; ok {
		var off bool
		if json.Unmarshal(v, &off) != nil {
			return nil, nil, "disabled is not true or false"
		}
		if off {
			base["off"] = "true"
		}
	}

	if remote, _, why := text("remote"); why != "" {
		return nil, nil, why
	} else if net, known := lsRemote[remote]; known {
		base["net"] = net
	} else if remote != "" && remote != "any" {
		return nil, nil, fmt.Sprintf("remote %.32q is not known", remote)
	}

	for _, d := range []struct {
		key   string
		field func(string) map[string]string
	}{
		{"remote-hosts", func(v string) map[string]string { return map[string]string{"host": v, "match": "exact"} }},
		{"remote-domains", func(v string) map[string]string { return map[string]string{"host": v} }},
		{"remote-addresses", func(v string) map[string]string { return map[string]string{"ip": v} }},
	} {
		v, ok := raw[d.key]
		if !ok {
			continue
		}
		values, ok := listOf(v)
		if !ok {
			return nil, nil, d.key + " is not a text or a list of texts, or is empty"
		}
		for _, s := range values {
			dests = append(dests, d.field(s))
		}
	}
	return base, dests, ""
}
