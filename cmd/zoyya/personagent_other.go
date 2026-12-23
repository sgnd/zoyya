//go:build !linux

package main

// personAgent starts no agent: on this system zoyyad has no polkit.
func personAgent() (stop func()) { return func() {} }
