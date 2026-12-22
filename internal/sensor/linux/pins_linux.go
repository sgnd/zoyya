package linux

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

// ErrPinFolder is the refusal of a pin folder another account could change.
var ErrPinFolder = errors.New("the pin folder is not root's alone")

// pinCheck is the name of the doctor line of the pin folder.
const pinCheck = "pin folder"

// MakePinFolder makes the folder zoyyad pins its eBPF objects in, path in
// the bpf file system, as root's with mode 0700, before anything is pinned.
// A folder already there is taken only when it is root's and closed to
// every other account; anything else is ErrPinFolder, and zoyyad does not
// start, because a pin another account placed or can replace would hold
// zoyyad's fail state. A bpf file system that is not mounted is no error:
// the check says so, and doctor shows it.
func MakePinFolder(path string) (sensor.Check, error) {
	var fs unix.Statfs_t
	parent := filepath.Dir(path)
	if err := unix.Statfs(parent, &fs); err != nil || fs.Type != unix.BPF_FS_MAGIC {
		return sensor.Check{Name: pinCheck,
			Message: "the bpf file system is not mounted at " + parent + ", so zoyyad cannot keep its programs and maps there",
			Fix:     "mount it at boot (systemd's sys-fs-bpf.mount does), then restart zoyyad"}, nil
	}
	if err := pinFolder(parent, filepath.Base(path), 0); err != nil {
		return sensor.Check{}, err
	}
	return sensor.Check{Name: pinCheck, Status: sensor.OK, Message: path + " is mode 0700 and owned by root"}, nil
}

// pinFolder makes the folder name in parent with mode 0700, or takes the one
// there, and checks it through its own descriptor: a folder, not a link,
// owned by owner, with no access for group or others. Only a folder this
// call made gets its mode set, through its descriptor. A name in a bpf file
// system has no dot: the kernel refuses one with EPERM, because dots are
// reserved there (bpf_lookup, kernel/bpf/inode.c).
func pinFolder(parent, name string, owner uint32) error {
	dir, err := unix.Open(parent, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", parent, err)
	}
	defer unix.Close(dir)
	err = unix.Mkdirat(dir, name, 0o700)
	made := err == nil
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("making %s: %w", filepath.Join(parent, name), err)
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s: %w: %v", filepath.Join(parent, name), ErrPinFolder, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(parent, name), err)
	}
	path := filepath.Join(parent, name)
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%s is not a folder: %w", path, ErrPinFolder)
	case st.Uid != owner:
		return fmt.Errorf("%s belongs to account %d: %w", path, st.Uid, ErrPinFolder)
	case made:
		// The umask may have taken bits away; it cannot have added any.
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	case st.Mode&0o077 != 0:
		return fmt.Errorf("%s has mode %04o, not 0700: %w", path, st.Mode&0o7777, ErrPinFolder)
	}
	return nil
}
