//go:build !linux && !darwin

package store

import (
	"io/fs"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/trust"
)

// On Windows the log will check owners and ACLs instead of modes. Until that
// is built, Open stops at the first folder it checks with
// PLATFORM_UNSUPPORTED, before it makes anything, so no file is opened with
// weaker checks.
func factsOf(fs.FileInfo) (trust.Folder, error) {
	return trust.Folder{}, out.Errf(out.PlatformUnsupported, "zoyyad runs on Linux and macOS for now",
		"the log is not built for this system yet")
}
