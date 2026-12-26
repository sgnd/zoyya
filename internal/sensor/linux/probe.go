package linux

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sgnd/zoyya/internal/out"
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
	asm.FnKtimeGetNs:             "bpf_ktime_get_ns",
	asm.FnGetSocketUid:           "bpf_get_socket_uid",
	asm.FnSkbLoadBytes:           "bpf_skb_load_bytes",
	asm.FnRingbufReserve:         "bpf_ringbuf_reserve",
	asm.FnRingbufSubmit:          "bpf_ringbuf_submit",
	asm.FnRingbufDiscard:         "bpf_ringbuf_discard",
}

// kernelFix is the fix of a missing kernel feature. It names the feature
// floor of the sensor; the message names the feature.
const kernelFix = "Zoyya's sensor needs Linux 5.9 or later with kernel BTF, cgroup v2 and this feature; " +
	"until it has them, Zoyya sees no connection on this system"

// capabilityFix is the fix when the kernel refuses zoyyad's probes: the
// service lacks a capability, the kernel may well have every feature.
const capabilityFix = "zoyyad needs the capabilities CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN to load its programs; " +
	"see what its service is given with `systemctl show -p CapabilityBoundingSet zoyyad`, remove any drop-in " +
	"that narrows it (`systemctl cat zoyyad` names them), then restart zoyyad"

// probe checks every feature, in a fixed order, and returns one check per
// feature and the names of the missing ones. A probe the kernel refuses
// (EPERM, EACCES) does not tell whether the feature is there: such probes
// give one "permission" line, after the others, and denied.
func probe(k kernelFeatures, cgroup string) (checks []sensor.Check, missing []string, denied bool) {
	refused := 0
	add := func(name, has, lacks string, err error) {
		if errors.Is(err, fs.ErrPermission) {
			refused++
			return
		}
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
	if refused > 0 {
		checks = append(checks, sensor.Check{Name: "permission", Status: sensor.Fail, Fix: capabilityFix,
			Message: fmt.Sprintf("zoyyad may not load eBPF programs: %d probe(s) of the sensor were refused (operation not permitted)", refused)})
	}
	return checks, missing, refused > 0
}

// startProbe probes the features for the sensor's start. When the sensor
// cannot start it returns why, and its checks end with a failed programs
// line.
func startProbe(k kernelFeatures, cgroup string) ([]sensor.Check, error) {
	checks, missing, denied := probe(k, cgroup)
	var err error
	switch {
	case denied:
		err = out.Errf(out.ServiceDenied, "run `zoyya doctor` to see which capability zoyyad needs",
			"zoyyad may not load eBPF programs (operation not permitted): its service lacks a capability")
	case len(missing) > 0:
		err = out.Errf(out.PlatformUnsupported, "run `zoyya doctor` to see what the kernel lacks",
			"the sensor cannot run on this kernel: it lacks %s", strings.Join(missing, ", "))
	default:
		return checks, nil
	}
	return append(checks, programsDownCheck(err)), err
}

// programsDownCheck is the failed programs line, with why they do not run.
func programsDownCheck(err error) sensor.Check {
	return sensor.Check{Name: sensor.ProgramsCheckName, Status: sensor.Fail,
		Message: "the sensor's programs do not run: " + err.Error(),
		Fix:     "put right the cause named here, then restart zoyyad"}
}

// mergeChecks adds c to checks. A programs line replaces the one before
// it, so doctor shows only whether the programs run now.
func mergeChecks(checks []sensor.Check, c ...sensor.Check) []sensor.Check {
	for _, n := range c {
		if n.Name == sensor.ProgramsCheckName {
			checks = slices.DeleteFunc(checks, func(o sensor.Check) bool { return o.Name == sensor.ProgramsCheckName })
		}
		checks = append(checks, n)
	}
	return checks
}
