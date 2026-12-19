package tier

// Key is what protections are keyed by: the noun, the area inside it when
// there is one, and the verb. It never holds the full path.
type Key struct {
	Scope string // the noun; empty for a built-in
	Area  string // the area inside a noun, empty if none
	Verb  string
}
