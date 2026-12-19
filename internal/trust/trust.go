// Package trust is the rule for a folder above a path that only root may
// change, such as the socket of zoyyad. Every check of such a folder uses
// this one rule, so a folder that two checks pass through gets one verdict.
//
// It reads facts the caller took from the file system; it opens nothing and
// has no platform code.
package trust

import (
	"fmt"
	"io/fs"
	"slices"
)

// Folder is what the rule reads of a folder above the path.
type Folder struct {
	Mode         fs.FileMode
	Owner, Group uint32
}

// SystemGroups are the groups of the system, per GOOS, that may write a
// folder of root above the path. On a stock system root is their only
// member; on macOS the account daemon has the group daemon as its primary
// group.
func SystemGroups(goos string) []uint32 {
	if goos == "darwin" {
		return []uint32{0, 1} // wheel, daemon
	}
	return []uint32{0} // root
}

// Above says why another account could rename what is in f, or "" when no
// account but root and account can. f must belong to root or account. A link
// is accepted here: the caller checks where it leads. A folder writable by
// others must be sticky (as /tmp is); one writable by its group must be
// sticky, or belong to root with a group of groups (SystemGroups).
func Above(f Folder, account uint32, groups []uint32) string {
	if f.Owner != 0 && f.Owner != account {
		return fmt.Sprintf("is owned by account %d", f.Owner)
	}
	perm := f.Mode.Perm()
	switch {
	case f.Mode.Type() == fs.ModeSymlink:
		return ""
	case !f.Mode.IsDir():
		return "is not a folder"
	case f.Mode&fs.ModeSticky != 0:
		return ""
	case perm&0o002 != 0:
		return fmt.Sprintf("can be written by every account (mode %#o)", perm)
	case perm&0o020 != 0 && (f.Owner != 0 || !slices.Contains(groups, f.Group)):
		return fmt.Sprintf("can be written by group %d (mode %#o), which is not a system group of a folder of root", f.Group, perm)
	}
	return ""
}
