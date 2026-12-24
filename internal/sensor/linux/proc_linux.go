package linux

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/sgnd/zoyya/internal/sensor"
	"golang.org/x/sys/unix"
)

// procHost reads /proc, and looks up paths in pid 1's mount namespace
// through root, /proc/1/root opened at start. The view of /proc/1/root does
// not depend on the mount namespace or sandbox zoyyad itself runs in.
type procHost struct {
	root      *os.File
	btrfsSeen atomic.Bool // an executable it opened was on btrfs
	hashes    *hashes
	proofs    *sensor.Proofs
}

func openProcHost() (*procHost, error) {
	fd, err := unix.Open("/proc/1/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening /proc/1/root: %w", err)
	}
	return &procHost{root: os.NewFile(uintptr(fd), "/proc/1/root"), hashes: newHashes(openExe),
		proofs: sensor.NewProofs(sensor.ProofFiles, bootNS)}, nil
}

// bootNS is the time since boot in ns, on the clock of process start
// times; 0 when it cannot be read, which proves no program that ended.
func bootNS() uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil || ts.Nano() <= 0 {
		return 0
	}
	return uint64(ts.Nano())
}

// Hash is the hash of exe from the cache, or "" while a worker hashes it.
func (h *procHost) Hash(pid uint32, exe sensor.Exe) string { return h.hashes.of(pid, exe) }

// Proofs is the cache of the paths proven files were proven at.
func (h *procHost) Proofs() *sensor.Proofs { return h.proofs }

// exeFile is the executable of a process, held by an O_PATH descriptor: no
// open of the file itself happens until the first Read, which opens that
// same file again (through /proc/self/fd) for reading. So a file on a file
// system not on the list, such as FUSE, whose open can wait on its server,
// is never opened: hashes checks stat first.
type exeFile struct {
	path *os.File
	rd   *os.File
}

// openExe holds the executable of pid for hashing, by an O_PATH
// descriptor: it keeps the file even when the process ends.
func openExe(pid uint32) (hashFile, error) {
	fd, err := unix.Open("/proc/"+strconv.FormatUint(uint64(pid), 10)+"/exe", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &exeFile{path: os.NewFile(uintptr(fd), "exe")}, nil
}

func (f *exeFile) stat() (hashKey, int64, error) {
	fd := int(f.path.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return hashKey{}, 0, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return hashKey{}, 0, err
	}
	return hashKey{file: sensor.FileID{Dev: uint64(st.Dev), Ino: st.Ino}, stamp: stampOf(&st)}, int64(fs.Type), nil
}

func (f *exeFile) Read(b []byte) (int, error) {
	if f.rd == nil {
		rd, err := os.Open("/proc/self/fd/" + strconv.Itoa(int(f.path.Fd())))
		if err != nil {
			return 0, err
		}
		f.rd = rd
	}
	return f.rd.Read(b)
}

func (f *exeFile) Close() error {
	var err error
	if f.rd != nil {
		err = f.rd.Close()
	}
	return errors.Join(err, f.path.Close())
}

func stampOf(st *unix.Stat_t) sensor.Stamp {
	return sensor.Stamp{Size: st.Size, Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano()}
}

func (h *procHost) Close() error { return h.root.Close() }

// Exe reads the link of /proc/<pid>/exe, then the file it opens (O_PATH: no
// read access to the file is needed) with its birth time where the file
// system keeps one and statx gives it, then the start time.
func (h *procHost) Exe(pid uint32) (sensor.Exe, error) {
	dir := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	link, err := os.Readlink(dir + "/exe")
	if err != nil {
		return sensor.Exe{}, err
	}
	fd, err := unix.Open(dir+"/exe", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return sensor.Exe{}, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	var fs unix.Statfs_t
	if serr := unix.Fstatfs(fd, &fs); serr != nil {
		err = errors.Join(err, serr)
	}
	// The birth time is optional: a statx that fails (refused by a seccomp
	// filter, say) leaves the file without one, and only the exception for
	// replaced files is lost.
	var stx unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx) != nil {
		stx.Mask = 0
	}
	_ = unix.Close(fd)
	if err != nil {
		return sensor.Exe{}, err
	}
	if fs.Type == unix.BTRFS_SUPER_MAGIC {
		h.btrfsSeen.Store(true)
	}
	stat, err := h.Stat(pid)
	if err != nil {
		return sensor.Exe{}, err
	}
	exe := sensor.Exe{Link: link, File: sensor.FileID{Dev: uint64(st.Dev), Ino: st.Ino}, Stamp: stampOf(&st),
		StartTicks: stat.StartTicks, FSMagic: int64(fs.Type)}
	if stx.Mask&unix.STATX_BTIME != 0 {
		exe.Birth, exe.HasBirth = stx.Btime.Sec*1_000_000_000+int64(stx.Btime.Nsec), true
	}
	return exe, nil
}

// Stat reads /proc/<pid>/stat.
func (h *procHost) Stat(pid uint32) (sensor.Stat, error) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return sensor.Stat{}, err
	}
	return sensor.ParseStat(b)
}

// PIDs lists the processes in /proc.
func (h *procHost) PIDs() ([]uint32, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var pids []uint32
	for _, e := range entries {
		if pid, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && e.IsDir() {
			pids = append(pids, uint32(pid))
		}
	}
	return pids, nil
}

// InRoot opens path under pid 1's root: absolute names and ".." stay inside
// it, and no symbolic link is followed.
func (h *procHost) InRoot(path string) (sensor.FileID, error) {
	fd, err := unix.Openat2(int(h.root.Fd()), path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return sensor.FileID{}, err
	}
	defer unix.Close(fd)
	return fileID(fd)
}

// LookUp is InRoot with the size and birth time, from the same descriptor.
func (h *procHost) LookUp(path string) (sensor.HostFile, error) {
	fd, err := unix.Openat2(int(h.root.Fd()), path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return sensor.HostFile{}, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return sensor.HostFile{}, err
	}
	f := sensor.HostFile{File: sensor.FileID{Dev: uint64(st.Dev), Ino: st.Ino}, Size: st.Size}
	var stx unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx) == nil && stx.Mask&unix.STATX_BTIME != 0 {
		f.Birth, f.HasBirth = stx.Btime.Sec*1_000_000_000+int64(stx.Btime.Nsec), true
	}
	return f, nil
}

// rootOnBtrfs tells whether pid 1's root is on btrfs.
func (h *procHost) rootOnBtrfs() bool { return onBtrfs(int(h.root.Fd())) }

// onBtrfs tells whether the file of fd is on btrfs; a file whose file
// system cannot be read counts as not.
func onBtrfs(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.BTRFS_SUPER_MAGIC
}

func fileID(fd int) (sensor.FileID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return sensor.FileID{}, err
	}
	return sensor.FileID{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// bpfExecMap is the exec map and its count of entries per account, as the
// seed and the sweep use them.
type bpfExecMap struct {
	entries, accounts *ebpf.Map
}

func (m bpfExecMap) Add(k execKey, v execEntry) error {
	if err := m.entries.Update(k, v, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
		return err
	}
	return nil
}

func (m bpfExecMap) Keys() ([]execKey, error) {
	var (
		keys []execKey
		k    execKey
		v    execEntry
	)
	it := m.entries.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	return keys, it.Err()
}

func (m bpfExecMap) Delete(k execKey) error {
	if err := m.entries.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// RecountAccounts rebuilds exec_uids from the charged entries of the exec
// map. The programs run meanwhile: an exec or exit between the read of the
// map and the write of a count is missed by that count, off by the few
// processes that started or ended in those microseconds, until the next
// recount an hour later.
func (m bpfExecMap) RecountAccounts() error {
	var (
		entries []execEntry
		k       execKey
		v       execEntry
	)
	it := m.entries.Iterate()
	for it.Next(&k, &v) {
		entries = append(entries, v)
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading %s: %w", execMapName, err)
	}
	want := charges(entries)
	var (
		stale []uint32
		uid   uint32
		n     uint64
	)
	ai := m.accounts.Iterate()
	for ai.Next(&uid, &n) {
		if _, ok := want[uid]; !ok {
			stale = append(stale, uid)
		}
	}
	err := ai.Err()
	for _, uid := range stale {
		if derr := m.accounts.Delete(uid); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
			err = errors.Join(err, derr)
		}
	}
	for uid, n := range want {
		if uerr := m.accounts.Update(uid, n, ebpf.UpdateAny); uerr != nil {
			err = errors.Join(err, uerr)
		}
	}
	return err
}

// perCPUSum sums the per-CPU counts in slot of m.
func perCPUSum(m *ebpf.Map, slot uint32) (uint64, error) {
	var perCPU []uint64
	if err := m.Lookup(slot, &perCPU); err != nil {
		return 0, err
	}
	var n uint64
	for _, c := range perCPU {
		n += c
	}
	return n, nil
}

// perCPUMax is the largest of the per-CPU values in slot of m.
func perCPUMax(m *ebpf.Map, slot uint32) (uint64, error) {
	var perCPU []uint64
	if err := m.Lookup(slot, &perCPU); err != nil {
		return 0, err
	}
	return slices.Max(append(perCPU, 0)), nil
}

// btrfsTypes tells whether the programs found btrfs's types when they were
// loaded with cache: in the kernel's BTF, or in the BTF of the btrfs module
// among the modules the load saw.
func btrfsTypes(cache *btf.Cache) bool {
	var bi *btf.Struct
	if k, err := cache.Kernel(); err == nil && k.TypeByName("btrfs_inode", &bi) == nil {
		return true
	}
	if mods, err := cache.Modules(); err != nil || !slices.Contains(mods, "btrfs") {
		return false
	}
	m, err := cache.Module("btrfs")
	return err == nil && m.TypeByName("btrfs_inode", &bi) == nil
}

// cgroup2Magic is the file system magic of a cgroup v2 tree.
const cgroup2Magic = 0x63677270

// runningKernel probes the kernel zoyyad runs on.
type runningKernel struct{}

func (runningKernel) CgroupV2(path string) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return err
	}
	if fs.Type != cgroup2Magic {
		return ebpf.ErrNotSupported
	}
	return nil
}

func (runningKernel) KernelBTF() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		return ebpf.ErrNotSupported
	} else if err != nil {
		return err
	}
	return nil
}

func (runningKernel) Openat2() error {
	fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT})
	if err == unix.ENOSYS {
		return ebpf.ErrNotSupported
	}
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// CgroupLink asks BPF_LINK_CREATE for a cgroup connect link with file
// descriptors that cannot be valid. A kernel with cgroup links (5.7 and
// later) looks the program up first and answers EBADF; one without
// BPF_LINK_CREATE answers EINVAL. cilium/ebpf runs the same probe inside
// link.AttachRawLink but does not export it.
func (runningKernel) CgroupLink() error {
	attr := struct{ progFD, targetFD, attachType, flags uint32 }{
		progFD: ^uint32(0), targetFD: ^uint32(0), attachType: uint32(ebpf.AttachCGroupInet4Connect)}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_LINK_CREATE, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	switch errno {
	case unix.EBADF:
		return nil
	case unix.EINVAL:
		return ebpf.ErrNotSupported
	case 0:
		_ = unix.Close(int(fd))
		return errors.New("BPF_LINK_CREATE made a link from file descriptors that cannot be valid")
	}
	return errno
}

func (runningKernel) ProgramType(t ebpf.ProgramType) error { return features.HaveProgramType(t) }
func (runningKernel) MapType(t ebpf.MapType) error         { return features.HaveMapType(t) }

// AttachType loads a program of type t that only returns 1, for hook a. A
// kernel without the hook refuses the load with EINVAL, before the
// verifier runs.
func (runningKernel) AttachType(t ebpf.ProgramType, a ebpf.AttachType) error {
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: t, AttachType: a, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return()}})
	if errors.Is(err, unix.EINVAL) {
		return ebpf.ErrNotSupported
	}
	if err != nil {
		return err
	}
	return p.Close()
}
func (runningKernel) Helper(t ebpf.ProgramType, fn asm.BuiltinFunc) error {
	return features.HaveProgramHelper(t, fn)
}
