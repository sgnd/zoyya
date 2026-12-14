package tier

import "strings"

// Key is what protections are keyed by: the noun, the area inside it when
// there is one, and the verb. It never holds the full path.
type Key struct {
	Scope string // the noun; empty for a built-in
	Area  string // the area inside a noun, empty if none
	Verb  string
}

// Command is the key as its words: noun, area and verb, one space apart, the
// way the command line writes the command ("rule group add", "status").
func (k Key) Command() string {
	return strings.Join(strings.Fields(k.Scope+" "+k.Area+" "+k.Verb), " ")
}

// KeyOf is the key of a command written as its words, one space apart. ok is
// false when the words are not those of a command with a tier row: a command
// without a tier has no key anyone may act on.
func KeyOf(command string) (Key, bool) {
	w := strings.Split(command, " ")
	var k Key
	switch len(w) {
	case 1:
		k = Key{Verb: w[0]}
	case 2:
		k = Key{Scope: w[0], Verb: w[1]}
	case 3:
		k = Key{Scope: w[0], Area: w[1], Verb: w[2]}
	default:
		return Key{}, false
	}
	if _, ok := tierTable[k]; !ok || k.Command() != command {
		return Key{}, false
	}
	return k, true
}
