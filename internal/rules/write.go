package rules

import (
	"bytes"
	"strconv"
)

// Marshal writes a set as rules.toml. The rules stay in the order they have,
// the keys of a rule always come in the same order, and a value that is the
// default is left out, so the same set always gives the same bytes.
// Parse(Marshal(s)) gives s back with two differences: the origin is not
// written, so every rule comes back as OriginLocal (ParseAs takes the origin
// instead), and an empty rule list comes back as nil. Comments are not kept.
// A set that is not valid is refused, so the file always reads back.
func Marshal(s Set) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if s.Mode != "" {
		b.WriteString("mode = " + quote(string(s.Mode)) + "\n")
	}
	for i := range s.Rules {
		if i > 0 || s.Mode != "" {
			b.WriteByte('\n')
		}
		writeRule(&b, &s.Rules[i])
	}
	return b.Bytes(), nil
}

func writeRule(b *bytes.Buffer, r *Rule) {
	b.WriteString("[[rule]]\n")
	str := func(key, value string) {
		if value != "" {
			b.WriteString(key + " = " + quote(value) + "\n")
		}
	}
	flag := func(key string, value bool) {
		if value {
			b.WriteString(key + " = true\n")
		}
	}
	str("id", r.ID)
	str("program", r.Program)
	str("group", r.Group)
	str("via", r.Via)
	flag("children", r.Children)
	str("identity", r.Identity)
	flag("signed", r.Signed)
	if r.Owner != OwnerAnyone {
		str("owner", r.Owner.String())
	}
	str("account", r.Account)
	if r.Direction != DirectionAny {
		str("direction", r.Direction.String())
	}
	str("host", r.Host)
	if r.Match != MatchDomain {
		str("match", r.Match.String())
	}
	str("ip", r.IP)
	str("net", r.Net.String())
	switch {
	case r.Port.IsAny():
	case r.Port.Lo == r.Port.Hi:
		b.WriteString("port = " + strconv.Itoa(int(r.Port.Lo)) + "\n")
	default:
		str("port", strconv.Itoa(int(r.Port.Lo))+"-"+strconv.Itoa(int(r.Port.Hi)))
	}
	if r.Protocol.Set {
		switch r.Protocol.Number {
		case ProtocolTCP:
			str("protocol", "tcp")
		case ProtocolUDP:
			str("protocol", "udp")
		case ProtocolICMP:
			str("protocol", "icmp")
		default:
			b.WriteString("protocol = " + strconv.Itoa(int(r.Protocol.Number)) + "\n")
		}
	}
	str("action", r.Action.String())
	if r.Expires.Kind != ExpiresNever {
		str("expires", r.Expires.String())
	}
	if r.Off {
		b.WriteString("enabled = false\n")
	}
	flag("priority", r.Priority)
	flag("protected", r.Protected)
	str("profile", r.Profile)
	str("note", r.Note)
}

// quote writes a TOML basic string. Validation has already refused control
// characters and bytes that are not UTF-8, so only the quote and the
// backslash need an escape.
func quote(s string) string {
	var b bytes.Buffer
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
