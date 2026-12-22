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
	// AttachType is whether a program of the type may be loaded for that
	// hook: a kernel can have a program type and not each of its hooks
	// (sock_release came in a later release than sock_create).
	AttachType(ebpf.ProgramType, ebpf.AttachType) error
	MapType(ebpf.MapType) error
	Helper(ebpf.ProgramType, asm.BuiltinFunc) error
}

// programTypes are the program types of the object, with their kernel
// names and the helpers their programs call. A helper is probed on the
// program type that calls it, because a kernel can have a helper for one
// type and not for another.
var programTypes = []struct {
	typ     ebpf.ProgramType
	name    string
	helpers []asm.BuiltinFunc
}{
	{ebpf.CGroupSockAddr, "cgroup_sock_addr", []asm.BuiltinFunc{
		asm.FnGetCurrentPidTgid, asm.FnGetCurrentUidGid, asm.FnGetCurrentComm, asm.FnGetCurrentTask,
		asm.FnGetSocketCookie, asm.FnGetNetnsCookie, asm.FnGetCurrentCgroupId, asm.FnKtimeGetBootNs,
		asm.FnProbeReadKernel, asm.FnRingbufOutput, asm.FnRingbufQuery, asm.FnMapLookupElem, asm.FnMapUpdateElem,
	}},
	{ebpf.CGroupSock, "cgroup_sock", []asm.BuiltinFunc{
		asm.FnGetSocketCookie, asm.FnGetNetnsCookie, asm.FnKtimeGetBootNs, asm.FnMapUpdateElem, asm.FnMapDeleteElem,
	}},
	{ebpf.CGroupSKB, "cgroup_skb", []asm.BuiltinFunc{
		asm.FnSkbLoadBytes, asm.FnGetSocketCookie, asm.FnMapLookupElem,
		asm.FnRingbufReserve, asm.FnRingbufSubmit, asm.FnRingbufDiscard,
	}},
	{ebpf.RawTracepoint, "raw_tracepoint", []asm.BuiltinFunc{
		asm.FnGetCurrentPidTgid, asm.FnGetCurrentUidGid, asm.FnGetCurrentComm, asm.FnGetCurrentTask,
		asm.FnCurrentTaskUnderCgroup, asm.FnKtimeGetBootNs, asm.FnProbeReadKernel, asm.FnRingbufOutput,
		asm.FnMapLookupElem, asm.FnMapUpdateElem, asm.FnMapDeleteElem,
	}},
}

// mapTypes are the map types of the object, with their kernel names.
var mapTypes = []struct {
	typ  ebpf.MapType
	name string
}{
	{ebpf.RingBuf, "ringbuf"},
	{ebpf.PerCPUArray, "percpu_array"},
	{ebpf.Hash, "hash"},
	{ebpf.LRUHash, "lru_hash"},
	{ebpf.Array, "array"},
	{ebpf.CGroupArray, "cgroup_array"},
	{ebpf.SkStorage, "sk_storage"},
}

// helperNames are the kernel names of the helpers the programs call.
var helperNames = map[asm.BuiltinFunc]string{
	asm.FnGetCurrentPidTgid:      "bpf_get_current_pid_tgid",
	asm.FnGetCurrentUidGid:       "bpf_get_current_uid_gid",
	asm.FnGetCurrentComm:         "bpf_get_current_comm",
	asm.FnGetCurrentTask:         "bpf_get_current_task",
	asm.FnGetSocketCookie:        "bpf_get_socket_cookie",
	asm.FnGetNetnsCookie:         "bpf_get_netns_cookie",
	asm.FnGetCurrentCgroupId:     "bpf_get_current_cgroup_id",
	asm.FnProbeReadKernel:        "bpf_probe_read_kernel",
	asm.FnRingbufOutput:          "bpf_ringbuf_output",
	asm.FnRingbufQuery:           "bpf_ringbuf_query",
	asm.FnMapLookupElem:          "bpf_map_lookup_elem",
	asm.FnMapUpdateElem:          "bpf_map_update_elem",
	asm.FnMapDeleteElem:          "bpf_map_delete_elem",
	asm.FnCurrentTaskUnderCgroup: "bpf_current_task_under_cgroup",
	asm.FnKtimeGetBootNs:         "bpf_ktime_get_boot_ns",
	asm.FnSkbLoadBytes:           "bpf_skb_load_bytes",
	asm.FnRingbufReserve:         "bpf_ringbuf_reserve",
	asm.FnRingbufSubmit:          "bpf_ringbuf_submit",
	asm.FnRingbufDiscard:         "bpf_ringbuf_discard",
}

// kernelFix is the fix of a missing kernel feature. It names the feature
// floor of the sensor; the message names the feature.
const kernelFix = "zoyya's sensor needs Linux 5.9 or later with kernel BTF, cgroup v2 and this feature; " +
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
	for _, pt := range programTypes {
		add("program type "+pt.name, "the kernel has program type "+pt.name, "the kernel lacks program type "+pt.name,
			k.ProgramType(pt.typ))
	}
	for _, a := range attachments {
		add("hook "+a.hook, "the kernel has hook "+a.hook, "the kernel lacks hook "+a.hook, k.AttachType(a.typ, a.attach))
	}
	for _, mt := range mapTypes {
		add("map type "+mt.name, "the kernel has map type "+mt.name, "the kernel lacks map type "+mt.name, k.MapType(mt.typ))
	}
	for _, pt := range programTypes {
		for _, fn := range pt.helpers {
			h := helperNames[fn]
			add("helper "+h+" in "+pt.name, "program type "+pt.name+" has helper "+h,
				"program type "+pt.name+" lacks helper "+h, k.Helper(pt.typ, fn))
		}
	}
	return checks, missing
}
