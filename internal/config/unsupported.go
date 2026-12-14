//go:build !linux && !darwin

package config

import (
	"io/fs"

	"github.com/sgnd/zoyya/internal/out"
)

// On Windows the store will live in %ProgramData%\zoyya and check owners and
// ACLs instead of modes. Until that is built, the store refuses to start, so
// nothing reads a file with weaker checks.

const readFlags = 0

func unsupported() error {
	return out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
		"the config store is not built for this system yet")
}

func supported() error { return unsupported() }

// DefaultPaths returns PLATFORM_UNSUPPORTED.
func DefaultPaths() (Paths, error) { return Paths{}, unsupported() }

func factsOf(fs.FileInfo) (facts, error) { return facts{}, unsupported() }
