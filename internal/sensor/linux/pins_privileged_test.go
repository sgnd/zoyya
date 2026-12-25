//go:build linux && privileged

package linux

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

// pinRoot mounts a bpf file system of the test's own in a temporary folder
// and makes the pin folder in it, as MakePinFolder does. Unmounting it at
// the end removes every pin, which detaches what the test left attached.
// Call it after testCgroup: cleanups run last first, so the pins go before
// the cgroup.
func pinRoot(t *testing.T) string {
	t.Helper()
	mnt := t.TempDir()
	if err := unix.Mount("bpf", mnt, "bpf", 0, "mode=0700"); err != nil {
		t.Fatalf("mounting a bpf file system: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(mnt, 0); err != nil {
			t.Errorf("unmounting the test's bpf file system: %v", err)
		}
	})
	if err := pinFolder(mnt, "zoyya", 0); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(mnt, "zoyya")
}

// startPinned runs s until the returned stop is called, and returns once
// its programs are attached. stop waits for Run and fails the test on its
// error.
func startPinned(t *testing.T, s *Sensor) (stop func()) {
	t.Helper()
	return startPinnedWith(t, s, discard{})
}

// startPinnedWith is startPinned with sink as Run's sink.
func startPinnedWith(t *testing.T, s *Sensor, sink sensor.Sink) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, sink) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-errc; err != nil {
			t.Errorf("the sensor: %v", err)
		}
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(10 * time.Second)
	for !attached(s) {
		if time.Now().After(deadline) {
			t.Fatalf("the programs were not attached: %+v", s.Checks())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return stop
}

// gens lists the generations of links of layout version in pins.
func gens(t *testing.T, pins string, version int) []uint64 {
	t.Helper()
	g, err := generations(newPinFolders(pins, version).links())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// pinnedExecEntry is the entry of the pinned exec map of layout version
// for pid.
func pinnedExecEntry(t *testing.T, pins string, version int, pid int) (execKey, execEntry, bool) {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(newPinFolders(pins, version).maps(), execMapName), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var (
		k execKey
		v execEntry
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if k.Tgid == uint32(pid) {
			return k, v, true
		}
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return execKey{}, execEntry{}, false
}

// execedEntry is the exec entry of pid once the exec program wrote it (a
// time of exec, not 0), or what the entry is after 5 seconds.
// exec.Cmd.Start returns when the child's close-on-exec pipe closes, which
// the kernel does before the exec tracepoint: until the exec program runs,
// the entry is the one the fork copied from the test process, which the
// seed wrote (time 0). A test that reads or changes the maps before then
// races the exec program.
func execedEntry(t *testing.T, pins string, pid int) (execKey, execEntry, bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		k, v, ok := pinnedExecEntry(t, pins, layoutVersion, pid)
		if ok && v.Time != 0 || time.Now().After(deadline) {
			return k, v, ok
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sleeper runs a copy of sleep on a tmpfs until the test ends, and returns
// its PID. Not sleep itself: in the VM of the kernel matrix it is on an
// overlayfs, where the seed writes no exec entry on purpose (stat and the
// kernel may name another file there), so the seed would have nothing to
// refill.
func sleeper(t *testing.T) int {
	t.Helper()
	src := tool("sleep")
	var fs unix.Statfs_t
	if err := unix.Statfs(src, &fs); err == nil {
		t.Logf("%s is on a file system of type %#x (overlayfs is %#x); the test runs a copy on a tmpfs", src, fs.Type, overlayfsMagic)
	}
	bin := filepath.Join(tmpfsDir(t), "sleep")
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// A pinned sensor's programs stay attached after zoyyad ends. The next
// start attaches its own before it detaches the old ones, so the hooks
// never go without a program: in between both are attached, and after it
// only the new ones, which see the connects.
func TestAnUpgradeAttachesTheNewProgramsBeforeTheOldGo(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	stopA := startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	stopA()
	if n := attachedPrograms(t, cg); n != len(attachments) {
		t.Fatalf("%d programs attached after the first zoyyad ended, want %d: the pins must keep them", n, len(attachments))
	}
	client(t, cg, "connect", 0) // the old programs still allow

	b := New(Options{Cgroup: path, Pins: pins})
	during := -1
	b.beforeRetire = func() error {
		during = attachedPrograms(t, cg)
		return nil
	}
	sink := make(chanSink, 256)
	runSensorWith(t, b, sink)
	if during != 2*len(attachments) {
		t.Fatalf("%d programs attached between the attach and the detach, want %d (old and new)", during, 2*len(attachments))
	}
	if n := attachedPrograms(t, cg); n != len(attachments) {
		t.Fatalf("%d programs attached after the upgrade, want %d", n, len(attachments))
	}
	if g := gens(t, pins, layoutVersion); !slices.Equal(g, []uint64{2}) {
		t.Fatalf("generations %v after the upgrade, want [2]", g)
	}
	res := client(t, cg, "connect", 0)
	if evs := eventsOf(t, sink, res.PID, 1); len(evs) == 0 {
		t.Fatal("the new programs saw no connect")
	}
}

// A start that ends after it attached its links and before it detached the
// older ones (a crash) leaves both attached: never none. Every program
// allows, so two only cost time. The next start leaves one.
func TestACrashBetweenAttachAndDetachLeavesBothThenOne(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()

	crash := errors.New("the test ends this start here, as a crash would")
	b := New(Options{Cgroup: path, Pins: pins})
	b.beforeRetire = func() error { return crash }
	if err := b.Run(context.Background(), discard{}); !errors.Is(err, crash) {
		t.Fatalf("the crashed start returned %v", err)
	}
	if n := attachedPrograms(t, cg); n != 2*len(attachments) {
		t.Fatalf("%d programs attached after the crash, want %d", n, 2*len(attachments))
	}
	if g := gens(t, pins, layoutVersion); !slices.Equal(g, []uint64{1, 2}) {
		t.Fatalf("generations %v after the crash, want [1 2]", g)
	}
	client(t, cg, "connect", 0)

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	if n := attachedPrograms(t, cg); n != len(attachments) {
		t.Fatalf("%d programs attached after the next start, want %d", n, len(attachments))
	}
	if g := gens(t, pins, layoutVersion); !slices.Equal(g, []uint64{3}) {
		t.Fatalf("generations %v after the next start, want [3]", g)
	}
}

// A start whose layout differs from the pinned one loads maps of its own,
// attaches its programs, and only then removes the other layout with its
// links and maps. Its new exec map is filled from /proc: a process that
// runs already gets an entry the daemon wrote (time 0).
func TestAnotherLayoutIsRemovedOnceTheNewOneIsAttached(t *testing.T) {
	path, cg := testCgroup(t)
	pins := pinRoot(t)
	old := New(Options{Cgroup: path, Pins: pins})
	other := newPinFolders(pins, layoutVersion+1)
	old.pins = &other
	startPinned(t, old)()
	pid := sleeper(t)

	b := New(Options{Cgroup: path, Pins: pins})
	during := -1
	b.beforeRetire = func() error {
		during = attachedPrograms(t, cg)
		return nil
	}
	startPinned(t, b)
	if during != 2*len(attachments) {
		t.Fatalf("%d programs attached between the attach and the detach, want %d", during, 2*len(attachments))
	}
	if n := attachedPrograms(t, cg); n != len(attachments) {
		t.Fatalf("%d programs attached after the layout changed, want %d", n, len(attachments))
	}
	if _, err := os.Lstat(other.maps()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the other layout %s is still there: %v", other.maps(), err)
	}
	if _, v, ok := pinnedExecEntry(t, pins, layoutVersion, pid); !ok || v.Time != 0 {
		t.Fatalf("the process that ran before the start: entry %+v, %v; want one the seed wrote", v, ok)
	}
}

// The exec map keeps its entries across a restart. A process that starts
// while no zoyyad runs gets its entry from the pinned exec program (a time
// of exec, not 0), and the next start leaves an entry there as it is: the
// seed refills only what the map lacks. So an executable a process swapped
// while zoyyad was stopped is not taken from /proc as the one it ran: the
// test puts another file in the entry, as a swap would leave it, and the
// restart keeps that file.
func TestARestartKeepsTheExecEntriesTheKernelWrote(t *testing.T) {
	path, _ := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()
	pid := sleeper(t)
	k, v, ok := execedEntry(t, pins, pid)
	if !ok || v.Time == 0 {
		t.Fatalf("a process started while zoyyad was stopped: entry %+v, %v; want one the exec program wrote", v, ok)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(newPinFolders(pins, layoutVersion).maps(), execMapName), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	swapped := v
	swapped.ExeIno ^= 1
	if err := m.Update(k, swapped, ebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	if _, got, ok := pinnedExecEntry(t, pins, layoutVersion, pid); !ok || got != swapped {
		t.Fatalf("after the restart the entry is %+v (%v), want %+v as it was", got, ok, swapped)
	}
}

// exec_uids is pinned, so a count left behind (a charged entry the sweep
// removed, an exit that did not uncharge) would outlive a restart. The
// start rebuilds it from the exec map: an account with no entry goes, and
// a count far past the entries comes back down to them. A process root
// starts while the programs run holds a charged entry, so root's count is
// at least 1 after the rebuild: a rebuild that dropped every account would
// fail too.
func TestARestartRebuildsTheAccountCounts(t *testing.T) {
	path, _ := testCgroup(t)
	pins := pinRoot(t)
	startPinned(t, New(Options{Cgroup: path, Pins: pins}))()
	pid := sleeper(t) // its exec runs the pinned exec program, which charges root
	if _, v, ok := execedEntry(t, pins, pid); !ok || v.Flags&execCharged == 0 || v.UID != 0 {
		t.Fatalf("the process root started: entry %+v, %v; want one charged to root", v, ok)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(newPinFolders(pins, layoutVersion).maps(), execAccountsName), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	const ghost, leaked = uint32(4242), uint64(1_000_000)
	for uid, n := range map[uint32]uint64{ghost: 999, 0: leaked} {
		if err := m.Update(uid, n, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}

	startPinned(t, New(Options{Cgroup: path, Pins: pins}))
	var n uint64
	if err := m.Lookup(ghost, &n); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("account %d holds no entry and still counts %d (%v)", ghost, n, err)
	}
	if err := m.Lookup(uint32(0), &n); err != nil || n == 0 || n >= leaked {
		t.Fatalf("root's count is %d (%v) after the restart, want it rebuilt from its entries", n, err)
	}
	t.Logf("root's count after the restart: %d", n)
}
