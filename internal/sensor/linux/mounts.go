package linux

import (
	"bufio"
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The file-system servers. A kernel thread's TCP connect to the server of
// a network file system mounted in the host's mount namespace is the
// program "kernel" (design section 1, rule 3's exception). The servers are
// the addresses the kernel prints in the super options of each such mount
// in /proc/1/mountinfo.
const (
	// mountTable is the mount table of pid 1's mount namespace.
	mountTable = "/proc/1/mountinfo"
	// serversFresh is how old a read of the mount table may be for a hit
	// to count.
	serversFresh = 10 * time.Second
	// maxMountTable bounds a read of the mount table.
	maxMountTable = 16 << 20
)

// serverKeys are, for each file-system type that counts, the super options
// that name its server. The type must match exactly: a FUSE mount reports
// "fuse.<name>", which its owner picks.
var serverKeys = map[string][]string{
	"nfs":  {"addr", "mountaddr"},
	"nfs4": {"addr", "mountaddr"},
	"cifs": {"addr"},
	"smb3": {"addr"},
}

// parseServers returns the server addresses of the network file systems in
// a mount table in the form of /proc/<pid>/mountinfo. A line it cannot read
// adds nothing.
func parseServers(table []byte) map[netip.Addr]struct{} {
	set := map[netip.Addr]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(table))
	sc.Buffer(make([]byte, 0, 4096), len(table)+1)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// id parent major:minor root mount-point options [optional...] - type source super-options
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+4 != len(f) {
			continue
		}
		keys := serverKeys[f[sep+1]]
		for _, opt := range strings.Split(f[sep+3], ",") {
			k, v, ok := strings.Cut(opt, "=")
			if !ok || !slices.Contains(keys, k) {
				continue
			}
			if a, err := netip.ParseAddr(v); err == nil {
				set[a.WithZone("").Unmap()] = struct{}{}
			}
		}
	}
	return set
}

// fileServers is the set of file-system servers, read again from the mount
// table on a miss, and on a hit from a read older than serversFresh. One
// read runs at a time; a caller that waited for a read that started after
// it asked takes that read's set.
type fileServers struct {
	read func() ([]byte, error)
	now  func() time.Time

	mu   sync.Mutex
	set  map[netip.Addr]struct{}
	at   time.Time // of the last read that worked; zero: none
	done time.Time // when the last read began, worked or not
}

// Has tells whether ip is the server of a network file system mounted in
// the host's mount namespace. A read that fails leaves no server.
func (s *fileServers) Has(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	asked := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.set[ip]; ok && asked.Sub(s.at) < serversFresh {
		return true
	}
	if !s.done.IsZero() && !s.done.Before(asked) {
		// A read began after the question: its answer is fresh enough.
		_, ok := s.set[ip]
		return ok
	}
	s.done = s.now()
	table, err := s.read()
	if err != nil || len(table) > maxMountTable {
		s.set, s.at = nil, time.Time{}
		return false
	}
	s.set, s.at = parseServers(table), s.done
	_, ok := s.set[ip]
	return ok
}
