//go:build linux && privileged

package linux

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

// The addresses the fail clients connect to: on the loopback interface of
// their own network namespace, but outside the loopback ranges, so the
// fail map judges them as any other destination.
const (
	failDest4 = "192.0.2.1"
	failDest6 = "2001:db8::1"
)

// failRoutes puts failDest4 and failDest6 on the loopback interface of this
// network namespace.
func failRoutes() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	ip := tool("ip")
	if ip == "" {
		return errors.New("no ip program")
	}
	for _, args := range [][]string{
		{"addr", "add", failDest4 + "/32", "dev", "lo"},
		{"-6", "addr", "add", failDest6 + "/128", "dev", "lo", "nodad"},
	} {
		if out, err := exec.Command(ip, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// why is "ok" for no error, "EPERM" for a hook's deny, and the error
// otherwise.
func why(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.EPERM):
		return "EPERM"
	}
	return err.Error()
}

// probeFlows tries one flow of each kind the connect and send programs
// judge: a TCP connect and a UDP send with an address, over IPv4 and IPv6,
// to the fail addresses, a UDP send to port 53 of each, and a TCP connect
// to loopback over each.
func probeFlows() map[string]string {
	out := map[string]string{}
	for _, c := range []struct{ name, network, host string }{
		{"tcp4", "tcp4", failDest4}, {"tcp6", "tcp6", failDest6},
		{"tcp4 loopback", "tcp4", "127.0.0.1"}, {"tcp6 loopback", "tcp6", "::1"},
	} {
		ln, err := net.Listen(c.network, net.JoinHostPort(c.host, "0"))
		if err != nil {
			out[c.name] = "listen: " + err.Error()
			continue
		}
		out[c.name] = why(dialVerdict(c.network, ln.Addr().String()))
		_ = ln.Close()
	}
	// A UDP send needs no listener: the hook judges it at the send.
	for _, c := range []struct{ name, network, host string }{{"udp4 dns", "udp4", failDest4}, {"udp6 dns", "udp6", failDest6}} {
		conn, err := net.ListenPacket(c.network, net.JoinHostPort(c.host, "0"))
		if err != nil {
			out[c.name] = "listen: " + err.Error()
			continue
		}
		_, err = conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP(c.host), Port: 53})
		out[c.name] = why(err)
		_ = conn.Close()
	}
	for _, c := range []struct{ name, network, host string }{{"udp4 send", "udp4", failDest4}, {"udp6 send", "udp6", failDest6}} {
		to, err := net.ListenPacket(c.network, net.JoinHostPort(c.host, "0"))
		if err != nil {
			out[c.name] = "listen: " + err.Error()
			continue
		}
		from, err := net.ListenPacket(c.network, net.JoinHostPort(c.host, "0"))
		if err != nil {
			out[c.name] = "listen: " + err.Error()
			_ = to.Close()
			continue
		}
		_, err = from.WriteTo([]byte("x"), to.LocalAddr())
		out[c.name] = why(err)
		_ = from.Close()
		_ = to.Close()
	}
	return out
}

// dialVerdict connects over TCP to addr, which listens, and closes the
// connection. A hook's deny is the connect's own error, at once; a
// timeout is no verdict but a handshake that did not finish within the
// second (a SYN lost on a loaded runner waits a second to be sent again),
// so the connect is tried again, three times at most.
func dialVerdict(network, addr string) error {
	var err error
	for range 3 {
		var conn net.Conn
		conn, err = net.DialTimeout(network, addr, time.Second)
		if err == nil {
			return conn.Close()
		}
		if ne := net.Error(nil); !errors.As(err, &ne) || !ne.Timeout() {
			return err
		}
	}
	return err
}

// failProbe tries each kind of flow once and says how each went.
func failProbe() error {
	if err := failRoutes(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(clientResult{PID: os.Getpid(), Probe: probeFlows()})
}

// failLoop connects over TCP to failDest4 again and again until the file
// "stop" appears in dir, and counts the connects that failed.
func failLoop(dir string) error {
	if err := failRoutes(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", failDest4+":0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if err := os.WriteFile(filepath.Join(dir, "started"), nil, 0o600); err != nil {
		return err
	}
	res := clientResult{PID: os.Getpid(), Probe: map[string]string{}}
	for {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			break
		}
		res.Tries++
		conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		if err != nil {
			res.Failed++
			res.Probe["last failure"] = why(err)
			continue
		}
		_ = conn.Close()
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

// failFlows runs failProbe in the cgroup, in a network namespace of its own.
func failFlows(t *testing.T, cg *os.File) map[string]string {
	t.Helper()
	return client(t, cg, "failprobe", 0).Probe
}

// allOK fails the test unless every flow of got passed.
func allOK(t *testing.T, when string, got map[string]string) {
	t.Helper()
	if len(got) != 8 {
		t.Fatalf("%s: %d kinds of flow probed, want 8: %v", when, len(got), got)
	}
	for k, v := range got {
		if v != "ok" {
			t.Errorf("%s: %s failed: %s", when, k, v)
		}
	}
}

// pinnedFail opens the fail map pinned in pins for the layout of this
// build.
func pinnedFail(t *testing.T, pins string) *ebpf.Map {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(newPinFolders(pins, layoutVersion).maps(), failMapName), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func monotonic(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

func readFail(t *testing.T, m *ebpf.Map) failState {
	t.Helper()
	var f failState
	if err := m.Lookup(uint32(0), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// End-to-end check 5, the open part, for the hook: zoyyad of this build
// keeps the fail map at fail-open, so once it is gone and its heartbeat is
// older than 3 seconds, every flow still passes. So does every heartbeat
// the map can hold under fail-open: never written, long ago, ahead of the
// clock. Fail-open never denies.
func TestFailOpenNeverDenies(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	s := New(Options{Cgroup: path, Pins: pins})
	stop := startPinned(t, s)
	m := pinnedFail(t, pins)
	if f := readFail(t, m); f.Action != failOpen || f.Heartbeat == 0 {
		t.Fatalf("the start wrote %+v, want fail-open with a heartbeat", f)
	}
	before := readFail(t, m).Heartbeat
	if err := s.Beat(); err != nil {
		t.Fatal(err)
	}
	if f := readFail(t, m); f.Heartbeat <= before || f.Action != failOpen {
		t.Fatalf("a beat wrote %+v after %d, want a later heartbeat, fail-open", f, before)
	}
	allOK(t, "while zoyyad runs", failFlows(t, cg))
	stop()
	if err := s.Beat(); err != nil { // after Run: nothing to write, no error
		t.Fatal(err)
	}
	time.Sleep(failAfter + time.Second)
	if f := readFail(t, m); monotonic(t)-f.Heartbeat <= uint64(failAfter) {
		t.Fatalf("the heartbeat %+v is not older than %v; something beat after zoyyad ended", f, failAfter)
	}
	allOK(t, "zoyyad gone, heartbeat stale", failFlows(t, cg))
	for name, beat := range map[string]uint64{"never written": 0, "long ago": 1, "ahead of the clock": monotonic(t) + uint64(time.Hour)} {
		if err := m.Put(uint32(0), failState{Heartbeat: beat, Action: failOpen}); err != nil {
			t.Fatal(err)
		}
		allOK(t, "fail-open, heartbeat "+name, failFlows(t, cg))
	}
}

// End-to-end check 5, the closed part, for the hook: the map written by
// hand, to pin the deny path itself. Flows pass while the heartbeat is
// fresh and are refused with EPERM from 3 seconds after it; an allow list
// of 0 lets nothing pass, not even loopback. A start in an open mode puts
// fail-open back before it attaches anything, so the flows pass again.
func TestFailClosedRefusesFlowsThreeSecondsAfterTheLastBeat(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()
	m := pinnedFail(t, pins)
	last := monotonic(t)
	if err := m.Put(uint32(0), failState{Heartbeat: last, Action: failClosed}); err != nil {
		t.Fatal(err)
	}
	allOK(t, "fail-closed, heartbeat fresh", failFlows(t, cg))
	got := waitRefused(t, cg, last)
	for k, v := range got {
		if v != "EPERM" {
			t.Errorf("fail-closed, empty allow list, heartbeat stale: %s: %s, want EPERM", k, v)
		}
	}

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	if f := readFail(t, m); f.Action != failOpen {
		t.Fatalf("after a start in an open mode the fail map holds %+v, want fail-open", f)
	}
	allOK(t, "after a start in an open mode", failFlows(t, cg))
}

// waitRefused probes until the TCP connect over IPv4 is refused, at most
// failAfter plus 2 seconds after last, and not before failAfter.
func waitRefused(t *testing.T, cg *os.File, last uint64) map[string]string {
	t.Helper()
	for {
		got := failFlows(t, cg)
		if got["tcp4"] != "ok" {
			if took := time.Duration(monotonic(t) - last); took < failAfter {
				t.Fatalf("refused %v after the last beat, before %v", took, failAfter)
			}
			return got
		}
		if time.Duration(monotonic(t)-last) > failAfter+2*time.Second {
			t.Fatalf("flows still pass %v after the last beat", time.Duration(monotonic(t)-last))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// policySink is a sink that tells a fail state the test sets.
type policySink struct {
	discard
	mu sync.Mutex
	f  sensor.FailState
}

func (p *policySink) set(f sensor.FailState) {
	p.mu.Lock()
	p.f = f
	p.mu.Unlock()
}

func (p *policySink) FailState() sensor.FailState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.f
}

// wantFlows fails the test unless each flow went as want says: "ok" for
// the names in pass, EPERM for every other.
func wantFlows(t *testing.T, when string, got map[string]string, pass ...string) {
	t.Helper()
	if len(got) != 8 {
		t.Fatalf("%s: %d kinds of flow probed, want 8: %v", when, len(got), got)
	}
	for k, v := range got {
		want := "EPERM"
		if slices.Contains(pass, k) {
			want = "ok"
		}
		if v != want {
			t.Errorf("%s: %s: %s, want %s", when, k, v, want)
		}
	}
}

// A strict mode, written by zoyyad itself, closes once zoyyad is gone (a
// crash or a stop: the pinned links stay), and its fail allow list is
// exactly the switches that are on: loopback for allow-localhost, port 53
// of the machine's resolvers (here failDest4) for allow-dns, and nothing
// else, not port 53 of another address. Each case then restarts zoyyad in
// an open mode, which opens the network again before the first beat.
func TestAStrictModeFailsClosedToItsAllowList(t *testing.T) {
	loop := []string{"tcp4 loopback", "tcp6 loopback"}
	for _, tt := range []struct {
		name string
		f    sensor.FailState
		pass []string
	}{
		{"both switches on", sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true}, append([]string{"udp4 dns"}, loop...)},
		{"allow-dns only", sensor.FailState{Closed: true, AllowDNS: true}, []string{"udp4 dns"}},
		{"allow-localhost only", sensor.FailState{Closed: true, AllowLocalhost: true}, loop},
		{"no switch", sensor.FailState{Closed: true}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, cg := testCgroup(t)
			pins := pinRoot(t)
			p := &policySink{}
			p.set(tt.f)
			s := New(Options{Cgroup: path, Pins: pins, Resolvers: []netip.Addr{netip.MustParseAddr(failDest4)}})
			stop := startPinnedWith(t, s, p)
			m := pinnedFail(t, pins)
			if f := readFail(t, m); f.Action != failClosed {
				t.Fatalf("the start wrote %+v, want fail-closed", f)
			}
			allOK(t, "strict mode, zoyyad runs", failFlows(t, cg))
			stop() // a crash leaves the same pins: Run ends, the links stay
			last := readFail(t, m).Heartbeat
			wantFlows(t, "strict mode, zoyyad gone", waitRefused(t, cg, last), tt.pass...)

			startPinned(t, New(Options{Cgroup: path, Pins: pins})) // restart in silent-allow
			allOK(t, "restarted in an open mode", failFlows(t, cg))
		})
	}
}

// The fail state follows the mode zoyyad has at its last beat: block-all
// that rolls back to silent-allow opens the fail state at the next beat,
// so a crash after the rollback leaves the network open; a restart in a
// strict mode closes it again at its start.
func TestTheFailStateFollowsARollbackAndARestart(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	p := &policySink{}
	p.set(sensor.FailState{Closed: true, AllowDNS: true, AllowLocalhost: true})
	s := New(Options{Cgroup: path, Pins: pins, Resolvers: []netip.Addr{netip.MustParseAddr(failDest4)}})
	stop := startPinnedWith(t, s, p)
	m := pinnedFail(t, pins)
	p.set(sensor.FailState{}) // the rollback
	if err := s.Beat(); err != nil {
		t.Fatal(err)
	}
	if f := readFail(t, m); f.Action != failOpen {
		t.Fatalf("after the rollback's beat: %+v, want fail-open", f)
	}
	stop()
	time.Sleep(failAfter + time.Second)
	allOK(t, "rolled back, then gone", failFlows(t, cg))

	p2 := &policySink{}
	p2.set(sensor.FailState{Closed: true})
	stop = startPinnedWith(t, New(Options{Cgroup: path, Pins: pins}), p2)
	if f := readFail(t, m); f.Action != failClosed {
		t.Fatalf("a restart in a strict mode wrote %+v, want fail-closed", f)
	}
	stop()
	wantFlows(t, "restarted strict, then gone", waitRefused(t, cg, readFail(t, m).Heartbeat))
}

// The way out at the console when zoyyad cannot run: removing the pin
// folder detaches every program, and a closed network opens at once.
func TestRemovingThePinsOpensAClosedNetwork(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	p := &policySink{}
	p.set(sensor.FailState{Closed: true})
	stop := startPinnedWith(t, New(Options{Cgroup: path, Pins: pins}), p)
	m := pinnedFail(t, pins)
	stop()
	wantFlows(t, "strict, gone", waitRefused(t, cg, readFail(t, m).Heartbeat))
	_ = m.Close()
	if err := os.RemoveAll(filepath.Join(pins, newPinFolders(pins, layoutVersion).layout)); err != nil {
		t.Fatal(err)
	}
	allOK(t, "after the pins were removed", failFlows(t, cg))
}

// End-to-end check 7, the open part, for the hook: a client connects again
// and again while zoyyad restarts, upgrades within its layout, and moves to
// another layout; not one connect fails.
func TestNoConnectFailsAcrossAnUpgrade(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(withMode("failloop"), "ZOYYA_SENSOR_TEST_DIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: unix.CLONE_NEWNET}
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the looping client did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	other := newPinFolders(pins, layoutVersion+1)
	old := New(Options{Cgroup: path, Pins: pins})
	old.pins = &other
	startPinned(t, old)()                                    // a build of another layout, then gone
	time.Sleep(failAfter + time.Second)                      // its heartbeat goes stale
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))() // the upgrade across layouts
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))   // a restart within the layout
	time.Sleep(failAfter + time.Second)

	if err := os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waited = true
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the looping client: %v", err)
	}
	var res clientResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("the looping client said %q: %v", stdout.Bytes(), err)
	}
	if res.Tries < 100 || res.Failed != 0 {
		t.Fatalf("%d of %d connects failed across the upgrades (%v); want none of at least 100", res.Failed, res.Tries, res.Probe)
	}
	t.Logf("%d connects, none failed", res.Tries)
}
