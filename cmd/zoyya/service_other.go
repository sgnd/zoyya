//go:build !linux

package main

import "github.com/sgnd/zoyya/internal/service"

// serviceManager is the service manager of this system: none zoyya can run
// yet.
func serviceManager() *service.Manager { return nil }
