//go:build !linux && !darwin

package store

import (
	"io/fs"

	"github.com/sgnd/zoyya/internal/out"
)

// On Windows the log will check owners and ACLs instead of modes. Until that
// is built, Open stops at the folder check of the config store, which
// answers PLATFORM_UNSUPPORTED, so no file is opened with weaker checks.
func ownerOf(fs.FileInfo) (uint32, error) {
	return 0, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
		"the log is not built for this system yet")
}
