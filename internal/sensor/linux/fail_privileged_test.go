//go:build linux && privileged

package linux

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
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
// to the fail addresses, and a TCP connect to loopback over each.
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
		conn, err := net.DialTimeout(c.network, ln.Addr().String(), time.Second)
		if err == nil {
			_ = conn.Close()
		}
		out[c.name] = why(err)
		_ = ln.Close()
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
	if len(got) != 6 {
		t.Fatalf("%s: %d kinds of flow probed, want 6: %v", when, len(got), got)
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

// End-to-end check 5, the closed part, for the hook. No build writes
// FAIL_CLOSED yet; the test writes it into the pinned map as a later
// build would, to prove the deny path: flows pass while the heartbeat is
// fresh, are refused with EPERM from 3 seconds after it, and loopback
// passes throughout. A start of this build puts fail-open back before it
// attaches anything, so the flows pass again.
func TestFailClosedRefusesFlowsThreeSecondsAfterTheLastBeat(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()
	m := pinnedFail(t, pins)
	const failClosed = 1 // FAIL_CLOSED of bpf/sensor.c; this build has no name for it
	last := monotonic(t)
	if err := m.Put(uint32(0), failState{Heartbeat: last, Action: failClosed}); err != nil {
		t.Fatal(err)
	}
	allOK(t, "fail-closed, heartbeat fresh", failFlows(t, cg))
	var got map[string]string
	for {
		got = failFlows(t, cg)
		if got["tcp4"] != "ok" {
			break
		}
		if time.Duration(monotonic(t)-last) > failAfter+2*time.Second {
			t.Fatalf("flows still pass %v after the last beat", time.Duration(monotonic(t)-last))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if took := time.Duration(monotonic(t) - last); took < failAfter {
		t.Fatalf("refused %v after the last beat, before %v", took, failAfter)
	}
	for k, v := range got {
		want := "EPERM"
		if strings.HasSuffix(k, "loopback") {
			want = "ok"
		}
		if v != want {
			t.Errorf("fail-closed, heartbeat stale: %s: %s, want %s", k, v, want)
		}
	}

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	if f := readFail(t, m); f.Action != failOpen {
		t.Fatalf("after a start of this build the fail map holds %+v, want fail-open", f)
	}
	allOK(t, "after a start of this build", failFlows(t, cg))
}

// End-to-end check 7, the open part, for the hook: a client connects again
// and again while zoyyad restarts, upgrades within its layout, and moves to
// another layout; not one connect fails. The closed part waits for the
// step that writes fail-closed.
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
