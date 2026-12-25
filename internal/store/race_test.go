//go:build race && (linux || darwin)

package store

// The race detector makes the SQLite driver about fifty times slower: a
// grouping of 100,000 rows takes 0.4 s without it and 28 s with it, on the
// same machine. Under it the test of a large log reads fewer rows; the time
// of 100,000 is measured without it, and so is the time of audit check at
// the row limit.
func init() { largeRows, checkTimed = 2000, false }
