package linux

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sgnd/zoyya/internal/sensor"
)

// kernelFeatures answers whether the running system has each thing the
// sensor needs. nil means yes, ebpf.ErrNotSupported no; any other error
// means the probe could not tell, which counts as no.
type kernelFeatures interface {
	CgroupV2(path string) error
	KernelBTF() error
	Openat2() error
	// CgroupLink is bpf_link for cgroups. Without it cilium/ebpf would
	// attach the old way, whose programs outlive zoyyad and add up across
	// restarts, so the sensor does not attach at all.
	CgroupLink() error
	ProgramType(ebpf.ProgramType) error
	MapType(ebpf.MapType) error
	Helper(ebpf.ProgramType, asm.BuiltinFunc) error
}

// helpers are the helpers the connect programs call, with their kernel
// names. A helper is probed on the program type that calls it, because a
// kernel can have a helper for one type and not for another.
var helpers = []struct {
	fn   asm.BuiltinFunc
	name string
}{
	{asm.FnGetCurrentPidTgid, "bpf_get_current_pid_tgid"},
	{asm.FnGetCurrentUidGid, "bpf_get_current_uid_gid"},
	{asm.FnGetCurrentComm, "bpf_get_current_comm"},
	{asm.FnGetCurrentTask, "bpf_get_current_task"},
	{asm.FnGetSocketCookie, "bpf_get_socket_cookie"},
	{asm.FnGetCurrentCgroupId, "bpf_get_current_cgroup_id"},
	{asm.FnProbeReadKernel, "bpf_probe_read_kernel"},
	{asm.FnRingbufOutput, "bpf_ringbuf_output"},
	{asm.FnMapLookupElem, "bpf_map_lookup_elem"},
}

// kernelFix is the fix of a missing kernel feature. It names the feature
// floor of the sensor; the message names the feature.
const kernelFix = "zoyya's sensor needs Linux 5.8 or later with kernel BTF, cgroup v2 and this feature; " +
	"until it has them, zoyya sees no connection on this system"

// probe checks every feature, in a fixed order, and returns one check per
// feature and the names of the missing ones.
func probe(k kernelFeatures, cgroup string) (checks []sensor.Check, missing []string) {
	add := func(name, has, lacks string, err error) {
		c := sensor.Check{Name: name, Status: sensor.OK, Message: has}
		switch {
		case errors.Is(err, ebpf.ErrNotSupported):
			c.Message = lacks
		case err != nil:
			c.Message = fmt.Sprintf("the probe for %s failed: %v", name, err)
		}
		if err != nil {
			c.Status, c.Fix = sensor.Fail, kernelFix
			missing = append(missing, name)
		}
		checks = append(checks, c)
	}
	add("cgroup v2", cgroup+" is a cgroup v2 tree", cgroup+" is not a cgroup v2 tree", k.CgroupV2(cgroup))
	add("kernel BTF", "the kernel describes its types (/sys/kernel/btf/vmlinux)",
		"the kernel does not describe its types: /sys/kernel/btf/vmlinux is missing", k.KernelBTF())
	add("openat2", "the kernel has openat2 with RESOLVE_IN_ROOT", "the kernel lacks openat2 with RESOLVE_IN_ROOT", k.Openat2())
	add("cgroup links", "the kernel has bpf_link for cgroups",
		"the kernel lacks bpf_link for cgroups: programs attached the old way would outlive zoyyad", k.CgroupLink())
	const sockAddr = "cgroup_sock_addr"
	add("program type "+sockAddr, "the kernel has program type "+sockAddr, "the kernel lacks program type "+sockAddr,
		k.ProgramType(ebpf.CGroupSockAddr))
	add("map type ringbuf", "the kernel has map type ringbuf", "the kernel lacks map type ringbuf", k.MapType(ebpf.RingBuf))
	add("map type percpu_array", "the kernel has map type percpu_array", "the kernel lacks map type percpu_array",
		k.MapType(ebpf.PerCPUArray))
	for _, h := range helpers {
		add("helper "+h.name, "program type "+sockAddr+" has helper "+h.name, "program type "+sockAddr+" lacks helper "+h.name,
			k.Helper(ebpf.CGroupSockAddr, h.fn))
	}
	return checks, missing
}
