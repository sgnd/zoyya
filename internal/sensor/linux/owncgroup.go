package linux

import (
	"bufio"
	"bytes"
	"errors"
	"path"
	"strings"
)

// errRootCgroup: zoyyad runs in the root cgroup. A rule that lets its own
// sockets skip the queue would then let every socket skip it, so the queue
// does not run.
var errRootCgroup = errors.New("zoyyad runs in the root cgroup, so its own sockets cannot be told from the rest")

// ownCgroupPath reads the cgroup v2 path of a process from its
// /proc/<pid>/cgroup (the line "0::<path>"), and the path's level: the
// count of its parts below the root, which `socket cgroupv2 level` takes.
func ownCgroupPath(procCgroup []byte) (string, uint32, error) {
	sc := bufio.NewScanner(bytes.NewReader(procCgroup))
	for sc.Scan() {
		p, ok := strings.CutPrefix(sc.Text(), "0::")
		if !ok {
			continue
		}
		return cgroupLevel(p)
	}
	return "", 0, errors.New("no cgroup v2 line in /proc/self/cgroup")
}

// cgroupLevel cleans p, a path below the cgroup root, and counts its parts.
func cgroupLevel(p string) (string, uint32, error) {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "\n") {
		return "", 0, errors.New("a cgroup path that is not absolute: " + p)
	}
	p = path.Clean(p)
	if p == "/" {
		return "", 0, errRootCgroup
	}
	return p, uint32(strings.Count(p, "/")), nil
}
