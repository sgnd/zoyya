//go:build linux && privileged

package linux

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/rules"
	"golang.org/x/sys/unix"
)

// pingProbe tries an ICMP echo over a ping socket of family af to dest,
// twice. send: a send with an address (no sendmsg hook runs; the egress
// program judges the packet). connect: a connect (the connect hook judges
// it), and when it passes, a send on the connected socket (the egress
// program judges it): on kernel 5.15 the connect hook does not judge a
// ping socket, so there the egress program is what holds. Each says "ok"
// when the echo reply came, "no reply" when none came within a second,
// and why it failed otherwise: connect says "EPERM" when the connect was
// denied.
func pingProbe(af int, dest netip.Addr) (send, connect string) {
	var (
		proto int
		typ   byte
		sa    unix.Sockaddr
	)
	switch {
	case af == unix.AF_INET && dest.Is4():
		proto, typ, sa = unix.IPPROTO_ICMP, 8, &unix.SockaddrInet4{Addr: dest.As4()}
	case af == unix.AF_INET6 && dest.Is6() && !dest.Is4In6():
		proto, typ, sa = unix.IPPROTO_ICMPV6, 128, &unix.SockaddrInet6{Addr: dest.As16()}
	default:
		return "bad probe", "bad probe"
	}
	open := func() (int, error) {
		fd, err := unix.Socket(af, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			return -1, err
		}
		tv := unix.Timeval{Sec: 1}
		return fd, unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	}
	echo := []byte{typ, 0, 0, 0, 0, 0, 0, 1, 'z'}

	// echoOn sends the echo on fd, to sa or, with sa nil, to the
	// connected peer, and waits for the reply.
	echoOn := func(fd int, sa unix.Sockaddr) string {
		err := againOnEINTR(func() error {
			if sa == nil {
				_, err := unix.Write(fd, echo)
				return err
			}
			return unix.Sendto(fd, echo, 0, sa)
		})
		if err != nil {
			return why(err)
		}
		err = againOnEINTR(func() error {
			_, _, err := unix.Recvfrom(fd, make([]byte, 64), 0)
			return err
		})
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return "no reply"
			}
			return why(err)
		}
		return "ok"
	}

	fd, err := open()
	if err != nil {
		send = "socket: " + err.Error()
	} else {
		send = echoOn(fd, sa)
	}
	if fd >= 0 {
		_ = unix.Close(fd)
	}

	fd, err = open()
	switch {
	case err != nil:
		connect = "socket: " + err.Error()
	default:
		if err = againOnEINTR(func() error { return unix.Connect(fd, sa) }); err != nil {
			connect = why(err)
		} else {
			connect = echoOn(fd, nil)
		}
	}
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	return send, connect
}

// againOnEINTR runs call again, a few times at most, while a signal cut it
// short. The Go runtime signals its own threads (to preempt a goroutine,
// for one), and a socket call with a timeout (SO_RCVTIMEO) is never
// restarted after a signal: it fails with EINTR.
func againOnEINTR(call func() error) error {
	err := call()
	for range 10 {
		if !errors.Is(err, unix.EINTR) {
			break
		}
		err = call()
	}
	return err
}

// standingProbe tries every flow of failProbe, and a ping over IPv4 and
// IPv6, to the fail addresses.
func standingProbe() error {
	if err := failRoutes(); err != nil {
		return err
	}
	// A new network namespace allows no group to open ping sockets.
	if err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 2147483647"), 0o644); err != nil {
		return err
	}
	probe := probeFlows()
	delete(probe, "udp4 dns") // the fail allow list's probes: the standing map judges them as any send
	delete(probe, "udp6 dns")
	probe["ping4 send"], probe["ping4 connect"] = pingProbe(unix.AF_INET, netip.MustParseAddr(failDest4))
	probe["ping6 send"], probe["ping6 connect"] = pingProbe(unix.AF_INET6, netip.MustParseAddr(failDest6))
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Probe: probe})
}

// pingOnlyProbe tries a ping over IPv4 to the fail address, and nothing
// else, so every byte its sockets send is ICMP.
func pingOnlyProbe() error {
	if err := failRoutes(); err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 2147483647"), 0o644); err != nil {
		return err
	}
	probe := map[string]string{}
	probe["ping4 send"], probe["ping4 connect"] = pingProbe(unix.AF_INET, netip.MustParseAddr(failDest4))
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Probe: probe})
}

// pinnedStanding opens the standing deny maps pinned in pins for the
// layout of this build.
func pinnedStanding(t *testing.T, pins string) (m4, m6 *ebpf.Map) {
	t.Helper()
	dir := newPinFolders(pins, layoutVersion).maps()
	open := func(name string) *ebpf.Map {
		m, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	return open(standing4Name), open(standing6Name)
}

// expectFlows fails the test unless each flow of got went as want says;
// a flow want lacks must pass. A denied ping may fail with EPERM (at the
// connect, or at the send) or lose its packet, so "denied" accepts both;
// it never accepts "ok", an echo that got out and back.
func expectFlows(t *testing.T, when string, got, want map[string]string) {
	t.Helper()
	if len(got) != 10 {
		t.Fatalf("%s: %d kinds of flow probed, want 10: %v", when, len(got), got)
	}
	for k, v := range got {
		w := want[k]
		switch {
		case w == "" && v != "ok":
			t.Errorf("%s: %s: %s, want ok", when, k, v)
		case w == "denied" && v != "EPERM" && v != "no reply":
			t.Errorf("%s: %s: %s, want it denied", when, k, v)
		case w != "" && w != "denied" && v != w:
			t.Errorf("%s: %s: %s, want %s", when, k, v, w)
		}
	}
}

func icmpDeny(prefix string) rules.StandingEntry {
	return rules.StandingEntry{Prefix: netip.MustParsePrefix(prefix), Slots: []rules.StandingSlot{
		{Protocol: rules.Protocol{Set: true, Number: rules.ProtocolICMP}, Rule: rules.RuleRef{Number: 1}},
	}}
}

func anyDeny(prefix string) rules.StandingEntry {
	return rules.StandingEntry{Prefix: netip.MustParsePrefix(prefix), Slots: []rules.StandingSlot{{Rule: rules.RuleRef{Number: 2}}}}
}

// The plan's case: a ping to a denied range is dropped while zoyyad is
// gone. No build fills the standing deny map yet (silent-allow selects
// nothing), so the test writes the pinned maps as a later build would,
// once zoyyad has stopped and its heartbeat is stale under fail-open. An
// ICMP rule drops pings over IPv4 and IPv6, by the egress program for a
// send, and by the connect hook for a connect or, on kernel 5.15, whose
// connect hook does not judge a ping socket, by the egress program for
// the send on the connected socket; it lets TCP and UDP pass;
// a rule for any protocol denies those too; loopback passes throughout. A
// start of this build empties the maps, and every flow passes again.
func TestStandingDenyHoldsWhileZoyyadIsGone(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()
	m4, m6 := pinnedStanding(t, pins)
	probe := func() map[string]string { return client(t, cg, "standingprobe", 0).Probe }

	expectFlows(t, "maps empty", probe(), nil)
	time.Sleep(failAfter + time.Second)
	expectFlows(t, "zoyyad gone, maps empty", probe(), nil)

	if err := syncStanding(m4, m6, []rules.StandingEntry{icmpDeny("192.0.2.0/24"), icmpDeny("2001:db8::/32")}); err != nil {
		t.Fatal(err)
	}
	expectFlows(t, "zoyyad gone, ICMP denied", probe(), map[string]string{
		"ping4 send": "denied", "ping4 connect": "denied", "ping6 send": "denied", "ping6 connect": "denied",
	})

	if err := syncStanding(m4, m6, []rules.StandingEntry{anyDeny(failDest4 + "/32"), anyDeny(failDest6 + "/128")}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, k := range []string{"tcp4", "tcp6", "udp4 send", "udp6 send"} {
		want[k] = "EPERM"
	}
	for _, k := range []string{"ping4 send", "ping6 send", "ping4 connect", "ping6 connect"} {
		want[k] = "denied"
	}
	got := probe()
	expectFlows(t, "zoyyad gone, every protocol denied", got, want)
	for k, v := range got {
		if strings.HasSuffix(k, "loopback") && v != "ok" {
			t.Errorf("loopback %s: %s", k, v)
		}
	}

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	var key standingKey4
	var v standingValue
	if m4.Iterate().Next(&key, &v) {
		t.Fatalf("after a start of this build the IPv4 standing deny map holds %+v", key)
	}
	expectFlows(t, "after a start of this build", probe(), nil)
}
