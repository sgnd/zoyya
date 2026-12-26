package linux

import (
	"encoding/binary"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// fileIDKernfs is FILEID_KERNFS: a handle of a kernfs file, as cgroup2's
// directories are, whose 8 bytes are the cgroup id.
const fileIDKernfs = 0xfe

// cgroupPath is the path below the cgroup root of the cgroup id, read by
// opening its directory by handle (zoyyad has CAP_DAC_READ_SEARCH).
func cgroupPath(id uint64) (string, error) {
	root, err := unix.Open(rootCgroup, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(root)
	fd, err := unix.OpenByHandleAt(root, unix.NewFileHandle(fileIDKernfs, binary.NativeEndian.AppendUint64(nil, id)),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", err
	}
	rel, ok := strings.CutPrefix(p, rootCgroup)
	if !ok {
		return "", os.ErrNotExist
	}
	if rel == "" {
		rel = "/"
	}
	return rel, nil
}
