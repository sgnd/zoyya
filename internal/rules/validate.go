package rules

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validate checks a set and lists its faults, one message each, up to
// MaxFaults. A set that Parse returned is valid; Validate is for a set built
// in code.
func (s Set) Validate() error {
	var f faultList
	validateSet(s, &f, nil)
	return f.err()
}

// validateSet checks mode and rules. A rule that skip names is left out: it
// already has faults from being read.
func validateSet(s Set, f *faultList, skip func(i int) bool) {
	if !s.Mode.valid() {
		f.add(0, "mode", "must be silent-allow, silent-deny, ask or block-all")
	}
	if len(s.Rules) > MaxRules {
		f.add(0, "rule", "more than %d rules", MaxRules)
		return
	}
	regexRules, globRules := 0, 0
	ids := map[string]int{}
	for i := range s.Rules {
		if skip != nil && skip(i) {
			continue
		}
		r := &s.Rules[i]
		if r.ID != "" {
			if first, dup := ids[r.ID]; dup {
				f.add(i+1, "id", "%q is already the id of rule %d", r.ID, first)
			} else {
				ids[r.ID] = i + 1
			}
		}
		// Count the rules each connection must try a pattern on before
		// checking one: a rule past the count is refused without compiling it.
		if r.Host != "" && r.Host != "*" {
			switch r.Match {
			case MatchRegex:
				if regexRules++; regexRules > MaxRegexRules {
					if regexRules == MaxRegexRules+1 {
						f.add(i+1, "host", "more than %d rules use a regular expression", MaxRegexRules)
					}
					continue
				}
			case MatchGlob:
				if globRules++; globRules > MaxGlobRules {
					if globRules == MaxGlobRules+1 {
						f.add(i+1, "host", "more than %d rules use a glob", MaxGlobRules)
					}
					continue
				}
			}
		}
		validateRule(i+1, r, f)
	}
}

const accountUsage = "must be a user id, a number such as 1000 (`id -u NAME` prints it)"

// parseAccount reads the account of a rule: a user id in decimal, in its one
// shortest form, so two rules for one account always read alike. The highest
// number is not an account: the system uses it for "none".
func parseAccount(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == math.MaxUint32 || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return uint32(n), true
}

// validateRule adds a fault for everything wrong with one rule.
func validateRule(num int, r *Rule, f *faultList) {
	bad := func(field, format string, args ...any) { f.add(num, field, format, args...) }

	switch {
	case r.Action == ActionNone:
		bad("action", "required: allow, deny, ask, hide or notify")
	case r.Action > ActionNotify:
		bad("action", "unknown action")
	}
	if r.Direction > DirectionIn {
		bad("direction", "unknown direction")
	}
	if r.Owner > OwnerSystem {
		bad("owner", "unknown owner")
	}
	if r.Account != "" {
		if _, ok := parseAccount(r.Account); !ok {
			bad("account", accountUsage)
		}
		if r.Owner != OwnerAnyone {
			bad("account", "use owner or account, not both")
		}
	}
	if r.Net > NetLocal {
		bad("net", "unknown kind of network")
	}
	if r.Match > MatchRegex {
		bad("match", "unknown way to match a host")
	}
	if r.Origin > OriginManaged {
		bad("origin", "unknown origin")
	}
	if msg := r.Expires.validate(); msg != "" {
		bad("expires", "%s", msg)
	}
	validatePort(r, bad)

	// program, group, via, children, identity, signed
	anyProgram := r.Program == "" || r.Program == "*"
	if r.Program != "" {
		if msg := checkProgram(r.Program); msg != "" {
			bad("program", "%s", msg)
		}
	}
	if r.Group != "" && r.Group != GroupSystem && r.Group != GroupSimulators {
		bad("group", "must be %s or %s", GroupSystem, GroupSimulators)
	}
	if r.Group != "" && !anyProgram {
		bad("group", "use program or group, not both")
	}
	if r.Via != "" {
		switch {
		case r.Via == "*":
			bad("via", "needs a program name or path, not *")
		default:
			if msg := checkProgram(r.Via); msg != "" {
				bad("via", "%s", msg)
			}
		}
		if anyProgram && r.Group == "" {
			bad("via", "needs program or group: the program that acts through it")
		}
	}
	if r.Children {
		switch {
		case anyProgram:
			bad("children", "needs program: the program whose children it covers")
		case r.Via != "":
			bad("children", "does not apply with via")
		}
	}
	if r.Identity != "" {
		switch {
		case anyProgram:
			bad("identity", "needs program: the program it pins")
		case r.Via != "":
			bad("identity", "does not apply with via")
		}
		if msg := checkIdentity(r.Identity); msg != "" {
			bad("identity", "%s", msg)
		}
	}
	if r.Signed && (!anyProgram || r.Group != "" || r.Via != "") {
		bad("signed", "applies to any program only: leave program, group and via out")
	}

	// destination
	dests := 0
	for _, set := range []struct {
		field string
		used  bool
	}{{"host", r.Host != ""}, {"ip", r.IP != ""}, {"net", r.Net != NetNone}} {
		if !set.used {
			continue
		}
		dests++
		if dests > 1 {
			bad(set.field, "use only one of host, ip and net")
		}
	}
	if r.Host != "" {
		if msg := checkHost(r.Host, r.Match); msg != "" {
			bad("host", "%s", msg)
		}
	} else if r.Match != MatchDomain {
		bad("match", "needs host")
	}
	if r.IP != "" {
		if _, msg := parseIPSpec(r.IP); msg != "" {
			bad("ip", "%s", msg)
		}
	}
	if r.Filter != "" {
		bad("filter", "not supported yet: a packet filter rule would never match, so it is refused")
	}

	// text
	if r.ID != "" {
		if msg := checkName(r.ID); msg != "" {
			bad("id", "%s", msg)
		}
	}
	if r.Profile != "" {
		if msg := checkName(r.Profile); msg != "" {
			bad("profile", "%s", msg)
		}
	}
	switch {
	case len(r.Note) > maxNoteBytes:
		bad("note", "longer than %d bytes", maxNoteBytes)
	case badText(r.Note):
		bad("note", "contains control characters or is not valid UTF-8")
	}
}

func validatePort(r *Rule, bad func(field, format string, args ...any)) {
	p := r.Port
	switch {
	case p.IsAny():
	case p.Lo == 0 || p.Hi == 0:
		bad("port", "a port is 1 to 65535")
	case p.Lo > p.Hi:
		bad("port", "the start of a range must not be above its end")
	case r.Protocol.Set && (r.Protocol.Number == ProtocolICMP || r.Protocol.Number == ProtocolICMPv6):
		bad("port", "icmp has no ports")
	}
}

// badText reports control characters and bytes that are not UTF-8.
func badText(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// checkProgram says what is wrong with the program of a rule: a path, a
// program identifier, or *. The value is only compared, never opened.
func checkProgram(s string) string {
	switch {
	case len(s) > maxProgramBytes:
		return fmt.Sprintf("longer than %d bytes", maxProgramBytes)
	case badText(s):
		return "contains control characters or is not valid UTF-8"
	case s == "*":
		return ""
	}
	if !strings.ContainsAny(s, `/\`) {
		if s == "." || s == ".." {
			return fmt.Sprintf("%q is not a program name", s)
		}
		return ""
	}
	if !isAbsolutePath(s) {
		return "a path must be absolute; a name has no slash"
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." {
			return `a path must not contain "." or ".." parts`
		}
	}
	return ""
}

// isAbsolutePath reads Unix paths and Windows paths (a drive, or a share).
func isAbsolutePath(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '/' || strings.HasPrefix(s, `\\`) {
		return true
	}
	return len(s) >= 3 && isASCIILetter(s[0]) && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func checkIdentity(s string) string {
	const usage = `must be signer:<name> or sha256:<64 hex digits>`
	switch {
	case len(s) > maxIdentityLen:
		return fmt.Sprintf("longer than %d bytes", maxIdentityLen)
	case badText(s):
		return "contains control characters or is not valid UTF-8"
	case strings.HasPrefix(s, "signer:"):
		if len(s) == len("signer:") {
			return usage
		}
		return ""
	case strings.HasPrefix(s, "sha256:"):
		digest := s[len("sha256:"):]
		if len(digest) != 64 {
			return "sha256 needs 64 hex digits"
		}
		for i := 0; i < len(digest); i++ {
			c := digest[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return "sha256 needs 64 hex digits"
			}
		}
		return ""
	}
	return usage
}

// checkName checks an id or a profile name.
func checkName(s string) string {
	if len(s) > maxNameBytes {
		return fmt.Sprintf("longer than %d bytes", maxNameBytes)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isASCIILetter(c) || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "may contain only letters, digits, hyphens, underscores and dots"
		}
	}
	return ""
}

// checkHost says what is wrong with the host of a rule, read the way match says.
func checkHost(host string, match HostMatch) string {
	if host == "*" {
		return ""
	}
	switch match {
	case MatchRegex:
		_, msg := compileRegex(host)
		return msg
	case MatchGlob:
		if len(host) > maxGlobBytes {
			return fmt.Sprintf("a glob is at most %d bytes", maxGlobBytes)
		}
		for i := 0; i < len(host); i++ {
			if c := host[i]; !(hostChar(c) || c == '.' || c == '*' || c == '?') {
				return "may contain only letters, digits, hyphens, underscores, dots, * and ?"
			}
		}
		if n := strings.Count(host, "*"); n > maxGlobStars {
			return fmt.Sprintf("at most %d * allowed", maxGlobStars)
		}
		return ""
	case MatchDomain, MatchExact:
		if len(host) > maxHostBytes {
			return fmt.Sprintf("longer than %d bytes", maxHostBytes)
		}
		name := host
		if match == MatchDomain {
			name = strings.TrimPrefix(host, "*.")
		}
		return checkHostName(name)
	}
	return "unknown way to match a host"
}

func hostChar(c byte) bool {
	return isASCIILetter(c) || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// checkHostName checks a plain host name or domain: labels of letters, digits,
// hyphens and underscores, in ASCII.
func checkHostName(name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] >= utf8.RuneSelf {
			return "use the punycode form (xn--...) of a name with non-ASCII letters"
		}
	}
	if strings.Contains(name, "*") {
		return `a wildcard is allowed only as a leading "*." ; use match = "glob" for other patterns`
	}
	if name == "" {
		return "empty host"
	}
	if len(name) > maxHostBytes {
		return fmt.Sprintf("longer than %d bytes", maxHostBytes)
	}
	for _, label := range strings.Split(name, ".") {
		switch {
		case label == "":
			return "empty label: check for a doubled or trailing dot"
		case len(label) > maxLabelBytes:
			return fmt.Sprintf("a label is longer than %d bytes", maxLabelBytes)
		}
		for i := 0; i < len(label); i++ {
			if !hostChar(label[i]) {
				return "may contain only letters, digits, hyphens, underscores and dots"
			}
		}
	}
	return ""
}

// compileRegex checks and compiles the regular expression of a host rule. It
// is read as RE2, which runs in time linear in the host, anchored at both ends
// and blind to case. A size cap stops an expression that is cheap to write and
// dear to run.
func compileRegex(pattern string) (*regexp.Regexp, string) {
	if len(pattern) > maxRegexBytes {
		return nil, fmt.Sprintf("a regular expression is at most %d bytes", maxRegexBytes)
	}
	if badText(pattern) {
		return nil, "contains control characters or is not valid UTF-8"
	}
	tree, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase)
	if err != nil {
		return nil, fmt.Sprintf("not a valid regular expression: %v", err)
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil, fmt.Sprintf("not a valid regular expression: %v", err)
	}
	if n := len(prog.Inst); n > maxRegexSteps {
		return nil, fmt.Sprintf("the expression is too large (%d steps, at most %d)", n, maxRegexSteps)
	}
	re, err := regexp.Compile("^(?:" + tree.String() + ")$")
	if err != nil {
		return nil, fmt.Sprintf("not a valid regular expression: %v", err)
	}
	return re, ""
}

// ipSpec is a destination address read from a rule: one address, a prefix or
// a range. A single address has lo == hi.
type ipSpec struct {
	lo, hi netip.Addr
	prefix netip.Prefix
	isCIDR bool
}

// parseIPSpec reads "192.0.2.1", "192.0.2.0/24" or "192.0.2.1-192.0.2.9" (and
// the same in IPv6).
func parseIPSpec(s string) (ipSpec, string) {
	addr := func(text string) (netip.Addr, string) {
		a, err := netip.ParseAddr(text)
		switch {
		case err != nil:
			return a, fmt.Sprintf("%q is not an IP address", text)
		case a.Zone() != "":
			return a, "an address with a zone is not allowed"
		case a.Is4In6():
			return a, "write an IPv4 address in its IPv4 form"
		}
		return a, ""
	}
	switch {
	case strings.Contains(s, "/"):
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return ipSpec{}, fmt.Sprintf("%q is not a valid prefix", s)
		}
		if p.Addr().Is4In6() {
			return ipSpec{}, "write an IPv4 prefix in its IPv4 form"
		}
		if p.Addr().Zone() != "" {
			return ipSpec{}, "an address with a zone is not allowed"
		}
		if p != p.Masked() {
			return ipSpec{}, fmt.Sprintf("the prefix has bits set past its length; write %s", p.Masked())
		}
		last := lastAddr(p)
		return ipSpec{lo: p.Addr(), hi: last, prefix: p, isCIDR: true}, ""
	case strings.Contains(s, "-"):
		a, b, _ := strings.Cut(s, "-")
		lo, msg := addr(a)
		if msg != "" {
			return ipSpec{}, msg
		}
		hi, msg := addr(b)
		if msg != "" {
			return ipSpec{}, msg
		}
		if lo.Is4() != hi.Is4() {
			return ipSpec{}, "both ends of a range must be of the same family"
		}
		if lo.Compare(hi) > 0 {
			return ipSpec{}, "the start of a range must not be above its end"
		}
		return ipSpec{lo: lo, hi: hi}, ""
	}
	a, msg := addr(s)
	if msg != "" {
		return ipSpec{}, msg
	}
	return ipSpec{lo: a, hi: a}, ""
}

// lastAddr is the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		return a.Unmap()
	}
	return a
}

// addrWidth is the bit length of the distance from lo to hi: 0 for one
// address, 8 for a /24. A smaller width is a narrower range.
func addrWidth(lo, hi netip.Addr) int {
	a, b := lo.As16(), hi.As16()
	// subtract b - a over 128 bits, from the low end
	var diff [16]byte
	borrow := 0
	for i := 15; i >= 0; i-- {
		d := int(b[i]) - int(a[i]) - borrow
		if d < 0 {
			d += 256
			borrow = 1
		} else {
			borrow = 0
		}
		diff[i] = byte(d)
	}
	for i := 0; i < 16; i++ {
		if diff[i] != 0 {
			width := 8 - leadingZeros(diff[i])
			return (15-i)*8 + width
		}
	}
	return 0
}

func leadingZeros(b byte) int {
	n := 0
	for mask := byte(0x80); mask != 0 && b&mask == 0; mask >>= 1 {
		n++
	}
	return n
}
