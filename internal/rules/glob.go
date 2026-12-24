package rules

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
