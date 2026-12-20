//go:build race && (linux || darwin)

package config

// The race detector makes the TOML library about ten times slower: a 3 MB
// rules file takes rules.Parse 3.5 s with it and 0.1 s without, on the same
// machine. A bound on the time of a read scales by this much.
func init() { slowFactor = 10 }
