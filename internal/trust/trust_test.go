package trust

import (
	"io/fs"
	"testing"
)

// The rule for a folder above the path, on made-up owners, groups and modes.
// The account besides root is 501 here; root is 0.
func TestAbove(t *testing.T) {
	const (
		uid    = 501
		other  = 502
		staff  = 20 // a group of people, not of the system
		wheel  = 0
		daemon = 1 // macOS: the group of /private/var/run
	)
	dir := fs.ModeDir
	cases := []struct {
		name  string
		goos  string
		f     Folder
		trust bool
	}{
		{"root, 0755", "linux", Folder{dir | 0o755, 0, wheel}, true},
		{"the account's own folder, 0700", "linux", Folder{dir | 0o700, uid, staff}, true},
		{"another account", "linux", Folder{dir | 0o755, other, wheel}, false},
		{"macOS /private/var/run: root, group daemon, 0775", "darwin", Folder{dir | 0o775, 0, daemon}, true},
		{"root, group wheel, 0775, macOS", "darwin", Folder{dir | 0o775, 0, wheel}, true},
		{"root, group root, 0775, Linux", "linux", Folder{dir | 0o775, 0, wheel}, true},
		{"group daemon is no system group on Linux", "linux", Folder{dir | 0o775, 0, daemon}, false},
		{"group-writable by another group", "darwin", Folder{dir | 0o775, 0, staff}, false},
		{"group-writable by another group, Linux", "linux", Folder{dir | 0o775, 0, staff}, false},
		{"group-writable by a system group, owner not root", "darwin", Folder{dir | 0o775, uid, daemon}, false},
		{"writable by others without the sticky bit", "darwin", Folder{dir | 0o777, 0, daemon}, false},
		{"writable by others only, without the sticky bit", "linux", Folder{dir | 0o757, 0, wheel}, false},
		{"writable by others with the sticky bit", "linux", Folder{dir | fs.ModeSticky | 0o777, 0, wheel}, true},
		{"group-writable by another group with the sticky bit", "linux", Folder{dir | fs.ModeSticky | 0o775, 0, staff}, true},
		{"a link owned by root", "darwin", Folder{fs.ModeSymlink | 0o755, 0, wheel}, true},
		{"a link of another account", "darwin", Folder{fs.ModeSymlink | 0o755, other, wheel}, false},
		{"a file", "linux", Folder{0o755, 0, wheel}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			why := Above(c.f, uid, SystemGroups(c.goos))
			if c.trust && why != "" {
				t.Fatalf("refused: %s", why)
			}
			if !c.trust && why == "" {
				t.Fatal("trusted; want a refusal")
			}
		})
	}
}
