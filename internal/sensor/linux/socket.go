package linux

import (
	"errors"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The sock map of bpf/sensor.c: for each TCP and UDP socket of the cgroup
// tree, from sock_create to sock_release, its network namespace and its
// last connect. An LRU: when it is full, the socket used least recently
// loses its entry, and nothing is then known of it.
const (
	sockMapName = "sock_map"
	sockMapSize = 65_536
)

// sockEntry mirrors struct sock_entry.
type sockEntry struct {
	Netns   uint64
	Created uint64    // ns since boot; 0 when a connect made the entry
	Last    connEvent // the last connect; its time is 0 before the first
}

// errTornEntry: the entry read for a socket holds another socket's connect.
// The LRU reuses a replaced element at once, so a read from user space that
// races an update can copy a mix of two entries.
var errTornEntry = errors.New("the socket's entry changed while it was read")

// socketOf turns the sock map's entry for cookie into the socket. exec is
// the exec entry of the process of the last connect as it stands now, nil
// when the process has none. The program of the last connect is:
//   - unknown (WhyExecSince) when that process ran exec at or after the
//     connect: it may run another program now, which sends on a socket
//     the old one connected (`bash -c 'x 3<>/dev/udp/h/p'`);
//   - unknown (WhyNoExecRecord) when the process has no exec entry now:
//     it ended, or the map had no room, and an exec since cannot be ruled
//     out;
//   - else proven as at the connect, with no time limit.
func socketOf(host sensor.Host, cookie uint64, e sockEntry, exec *execEntry) (sensor.Socket, error) {
	sock := sensor.Socket{Cookie: cookie, Netns: e.Netns, Created: e.Created != 0}
	if e.Last.Time == 0 {
		return sock, nil
	}
	if e.Last.Cookie != cookie {
		return sensor.Socket{}, errTornEntry
	}
	r, err := decodeConn(e.Last)
	if err != nil {
		return sensor.Socket{}, err
	}
	sock.Connected, sock.Last, sock.LastTime = true, r.event, r.time
	switch {
	case exec == nil:
		r.kernel.NoExecRecord = true
		sock.Last.Program = sensor.Identify(host, r.kernel)
	case exec.Time >= r.time:
		sock.Last.Program = sensor.Program{Why: sensor.WhyExecSince}
	default:
		sock.Last.Program = sensor.Identify(host, r.kernel)
	}
	return sock, nil
}
