package rules

import (
	"sort"
	"strconv"
	"time"
)

// Field is one field of a rule as `rule create` and `rule edit` take it: the
// flag name without its dashes, and its text.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// flagDirections are the words of --direction; the file says out and in.
var flagDirections = [...]string{"any", "outgoing", "incoming"}

// ApplyFields returns r with the fields set to the text a person typed. The
// empty text clears a field, as "any" does for a port and a protocol. A span
// for expires (5m) ends at now plus the span. The rule that comes back is
// validated; every fault is a FieldError in a ValidationError, which matches
// ErrInvalid. r itself is not changed.
func ApplyFields(r Rule, fields map[string]string, now time.Time) (Rule, error) {
	var f faultList
	bad := func(field, format string, args ...any) { f.add(0, field, format, args...) }
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		v := fields[name]
		switch name {
		case "program":
			r.Program = v
		case "group":
			r.Group = v
		case "via":
			r.Via = v
		case "identity":
			r.Identity = v
		case "account":
			r.Account = v
		case "host":
			r.Host = v
		case "ip":
			r.IP = v
		case "profile":
			r.Profile = v
		case "note":
			r.Note = v
		case "children", "signed", "priority", "protected":
			b, ok := parseBool(v)
			if !ok {
				bad(name, "must be true or false")
				continue
			}
			*boolField(&r, name) = b
		case "owner":
			if i, ok := word(v, ownerNames[:]); ok {
				r.Owner = Owner(i)
			} else {
				bad(name, "must be me, system or anyone")
			}
		case "direction":
			if i, ok := word(v, flagDirections[:]); ok {
				r.Direction = Direction(i)
			} else {
				bad(name, "must be outgoing, incoming or any")
			}
		case "match":
			if i, ok := word(v, matchNames[:]); ok {
				r.Match = HostMatch(i)
			} else {
				bad(name, "must be domain, exact, glob or regex")
			}
		case "net":
			if i, ok := word(v, netNames[:]); ok {
				r.Net = NetClass(i)
			} else {
				bad(name, "must be dns, local, broadcast, multicast or bonjour")
			}
		case "action":
			if i, ok := word(v, actionNames[:]); ok && i != 0 {
				r.Action = Action(i)
			} else {
				bad(name, "must be allow, deny, ask, hide or notify")
			}
		case "port":
			if v == "" {
				r.Port = Port{}
			} else if p, msg := readPort(v); msg != "" {
				bad(name, "%s", msg)
			} else {
				r.Port = p
			}
		case "protocol":
			if v == "" {
				r.Protocol = Protocol{}
			} else if p, msg := readProtocol(v); msg != "" {
				bad(name, "%s", msg)
			} else {
				r.Protocol = p
			}
		case "expires":
			if v == "" {
				r.Expires = Expiry{}
			} else if e, err := ParseExpiry(v); err != nil {
				bad(name, "%v", err)
			} else {
				r.Expires = e.Resolve(now)
			}
		default:
			bad(name, "not a field of a rule")
		}
	}
	if err := f.err(); err != nil {
		return Rule{}, err
	}
	var vf faultList
	validateRule(0, &r, &vf)
	if err := vf.err(); err != nil {
		return Rule{}, err
	}
	return r, nil
}

// FieldValues is the inverse of ApplyFields: the fields of r that differ
// from the default, in the order of the file. ApplyFields of them on an
// empty rule gives r again, without its ID and origin, which no flag sets.
func FieldValues(r Rule) []Field {
	var out []Field
	add := func(name, value string) {
		if value != "" {
			out = append(out, Field{name, value})
		}
	}
	flag := func(name string, b bool) {
		if b {
			out = append(out, Field{name, "true"})
		}
	}
	add("program", r.Program)
	add("group", r.Group)
	add("via", r.Via)
	flag("children", r.Children)
	add("identity", r.Identity)
	flag("signed", r.Signed)
	if r.Owner != OwnerAnyone {
		add("owner", r.Owner.String())
	}
	add("account", r.Account)
	if r.Direction != DirectionAny {
		add("direction", enumName(flagDirections[:], uint8(r.Direction)))
	}
	add("host", r.Host)
	if r.Match != MatchDomain {
		add("match", r.Match.String())
	}
	add("ip", r.IP)
	add("net", r.Net.String())
	switch {
	case r.Port.IsAny():
	case r.Port.Lo == r.Port.Hi:
		add("port", strconv.Itoa(int(r.Port.Lo)))
	default:
		add("port", strconv.Itoa(int(r.Port.Lo))+"-"+strconv.Itoa(int(r.Port.Hi)))
	}
	if r.Protocol.Set {
		add("protocol", protocolText(r.Protocol.Number))
	}
	add("action", r.Action.String())
	if r.Expires.Kind != ExpiresNever {
		add("expires", r.Expires.String())
	}
	flag("priority", r.Priority)
	flag("protected", r.Protected)
	add("profile", r.Profile)
	add("note", r.Note)
	return out
}

// FieldOf returns the text of one field of r, "" for the default.
func FieldOf(r Rule, name string) string {
	for _, f := range FieldValues(r) {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func protocolText(n uint8) string {
	switch n {
	case ProtocolTCP:
		return "tcp"
	case ProtocolUDP:
		return "udp"
	case ProtocolICMP:
		return "icmp"
	}
	return strconv.Itoa(int(n))
}

func parseBool(s string) (bool, bool) {
	switch s {
	case "true":
		return true, true
	case "false", "":
		return false, true
	}
	return false, false
}

func boolField(r *Rule, name string) *bool {
	switch name {
	case "children":
		return &r.Children
	case "signed":
		return &r.Signed
	case "priority":
		return &r.Priority
	}
	return &r.Protected
}

// word returns the index of s in names. The empty text is the default, 0.
func word(s string, names []string) (int, bool) {
	if s == "" {
		return 0, true
	}
	for i, n := range names {
		if n != "" && n == s {
			return i, true
		}
	}
	return 0, false
}
