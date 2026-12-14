package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The limits of the text fields, in bytes after escaping.
const (
	MaxHost    = 253      // a host name
	MaxPath    = 4096     // a program path
	MaxArgs    = 8 << 10  // the arguments of one audit row, as JSON
	MaxNote    = 1 << 10  // one argument value
	MaxShort   = 128      // an account, an agent name, a command, an outcome, a hash
	MaxRow     = 16 << 10 // the canonical content of one audit row
	MaxParents = 64       // programs above the one that connects
)

// cutMark ends a value that was cut to its limit.
const cutMark = "..."

// clean makes outside text safe to store and print: invalid UTF-8, control
// characters, line breaks and the characters that reorder text are escaped,
// a backslash is doubled, and the result is at most max bytes, cut between
// two escapes and marked when it was longer.
func clean(s string, max int) string {
	var b strings.Builder
	cut := -1 // the length to cut to, once the text no longer fits
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		piece := escapeRune(s[i:i+size], r, size)
		if cut < 0 && b.Len()+len(piece) > max-len(cutMark) {
			cut = b.Len()
		}
		if b.Len()+len(piece) > max {
			return b.String()[:cut] + cutMark
		}
		b.WriteString(piece)
		i += size
	}
	return b.String()
}

func escapeRune(raw string, r rune, size int) string {
	switch {
	case r == utf8.RuneError && size == 1:
		return fmt.Sprintf(`\x%02x`, raw[0])
	case r == '\\':
		return `\\`
	case r == '\n':
		return `\n`
	case r == '\r':
		return `\r`
	case r == '\t':
		return `\t`
	case r < 0x20 || r == 0x7f:
		return fmt.Sprintf(`\x%02x`, r)
	case r >= 0x80 && r < 0xa0, r == 0x2028, r == 0x2029, r == 0xfeff, unicode.Is(unicode.Bidi_Control, r):
		return fmt.Sprintf(`\u%04x`, r)
	}
	return raw
}

// secretNames are argument names that hold a secret even when the caller
// did not mark them: a mark that was forgotten must not put a secret in the
// log.
var secretNames = []string{"secret", "token", "password", "passphrase"}

// redact returns what the audit keeps of a secret: the first 8 hex digits
// of its SHA-256.
func redact(v string) string {
	sum := sha256.Sum256([]byte(v))
	return "[secret sha256:" + hex.EncodeToString(sum[:4]) + "]"
}

func isSecret(a Arg) bool {
	if a.Secret {
		return true
	}
	n := strings.ToLower(a.Name)
	for _, s := range secretNames {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}
