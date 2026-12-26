package rules

import (
	"regexp/syntax"
	"strings"
)

// globMatch reports whether s matches pattern, where * is any run of bytes
// within one label (no dot) and ? is any one byte but a dot. Nothing else is
// special. Since neither crosses a dot, each dot of the pattern meets the dot
// of s at the same position, so remembering only the last * is enough: a
// pattern cannot cost more than len(pattern) * len(s) steps.
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	nextPx, nextSx := 0, 0 // where to resume after the last *
	for px < len(pattern) || sx < len(s) {
		if px < len(pattern) {
			switch c := pattern[px]; c {
			case '*':
				nextPx, nextSx = px, sx+1
				px++
				continue
			case '?':
				if sx < len(s) && s[sx] != '.' {
					px++
					sx++
					continue
				}
			default:
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(s) && s[nextSx-1] != '.' {
			px, sx = nextPx, nextSx
			continue
		}
		return false
	}
	return true
}

// globLiterals counts the bytes of a glob pattern that are not wildcards.
func globLiterals(pattern string) int {
	n := 0
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '*' && pattern[i] != '?' {
			n++
		}
	}
	return n
}

// probeNames are unrelated host names of different shapes. A pattern that
// matches all of them says nothing about the destination.
var probeNames = [...]string{"a", "zoyya-probe-7q.invalid", "x.y.z.example.org", "203.0.113.9"}

// matchesEveryName reports whether match accepts every probe name, so the
// rule ranks as any host and never above an address range.
func matchesEveryName(match func(string) bool) bool {
	for _, n := range probeNames {
		if !match(n) {
			return false
		}
	}
	return true
}

// regexNamesDomain reports whether a regular expression names a domain: the
// whole pattern is fixed text, or every name it matches ends with fixed text
// that holds a dot and then a letter or digit (.+\.example\.com, .+\.com).
// Any other expression, however narrow it looks ([a-z0-9.-]{2,} misses only
// one-character names), ranks as any host. The check reads the parsed
// expression, not sample names, so a pattern cannot pass it by matching
// nearly everything. The pattern was already checked by compileRegex.
func regexNamesDomain(pattern string) bool {
	tree, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase)
	if err != nil {
		return false
	}
	tree = tree.Simplify()
	for tree.Op == syntax.OpCapture {
		tree = tree.Sub[0]
	}
	subs := []*syntax.Regexp{tree}
	if tree.Op == syntax.OpConcat {
		subs = tree.Sub
	}
	for len(subs) > 0 && isAnchor(subs[len(subs)-1].Op) {
		subs = subs[:len(subs)-1]
	}
	for len(subs) > 0 && isAnchor(subs[0].Op) {
		subs = subs[1:]
	}
	var suffix []rune
	whole := true
	for i := len(subs) - 1; i >= 0; i-- {
		if subs[i].Op != syntax.OpLiteral {
			whole = false
			break
		}
		suffix = append(append([]rune{}, subs[i].Rune...), suffix...)
	}
	if len(suffix) == 0 {
		return false
	}
	if whole {
		return true
	}
	dot := strings.IndexRune(string(suffix), '.')
	if dot < 0 {
		return false
	}
	for _, r := range string(suffix)[dot+1:] {
		if r != '.' && r != '-' {
			return true
		}
	}
	return false
}

func isAnchor(op syntax.Op) bool {
	switch op {
	case syntax.OpBeginText, syntax.OpEndText, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpEmptyMatch:
		return true
	}
	return false
}
