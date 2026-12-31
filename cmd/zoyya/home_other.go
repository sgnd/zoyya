//go:build !unix

package main

// checkOwner checks nothing here: this system has no sudo that keeps HOME.
func checkOwner(string) error { return nil }
