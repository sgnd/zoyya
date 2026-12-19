package tier

// Key is what protections are keyed by: the noun, the area inside it when
// there is one, and the verb. It never holds the full path.
type Key struct {
	Scope string // the noun; empty for a built-in
	Area  string // the area inside a noun, empty if none
	Verb  string
}

// KeyOfPath is the key of a command given as its words: the first word is
// the noun, the last the verb, and a word between them the area. A built-in
// has only a verb. No words, or more than three, give the zero key, which has
// no row. It does not look at the table.
func KeyOfPath(path []string) Key {
	switch len(path) {
	case 1:
		return Key{Verb: path[0]}
	case 2:
		return Key{Scope: path[0], Verb: path[1]}
	case 3:
		return Key{Scope: path[0], Area: path[1], Verb: path[2]}
	}
	return Key{}
}
