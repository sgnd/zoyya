package linux

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
)

// fakeKernel answers each probe with nil, unless missing names it.
type fakeKernel struct {
	missing map[string]error
}

func (k fakeKernel) answer(key string) error { return k.missing[key] }

func (k fakeKernel) CgroupV2(path string) error           { return k.answer("cgroup " + path) }
func (k fakeKernel) KernelBTF() error                     { return k.answer("btf") }
func (k fakeKernel) Openat2() error                       { return k.answer("openat2") }
func (k fakeKernel) CgroupLink() error                    { return k.answer("cgroup link") }
func (k fakeKernel) ProgramType(t ebpf.ProgramType) error { return k.answer(t.String()) }
func (k fakeKernel) MapType(t ebpf.MapType) error         { return k.answer(t.String()) }
func (k fakeKernel) AttachType(t ebpf.ProgramType, a ebpf.AttachType) error {
	return k.answer(fmt.Sprintf("%v %v", t, a))
}
func (k fakeKernel) Helper(t ebpf.ProgramType, fn asm.BuiltinFunc) error {
	return k.answer(fmt.Sprintf("%v %v", t, fn))
}

// The probes, in order, on a kernel that has every feature.
var allPresent = []sensor.Check{
	{Name: "cgroup v2", Status: sensor.OK, Message: "/sys/fs/cgroup is a cgroup v2 tree"},
	{Name: "kernel BTF", Status: sensor.OK, Message: "the kernel describes its types (/sys/kernel/btf/vmlinux)"},
	{Name: "openat2", Status: sensor.OK, Message: "the kernel has openat2 with RESOLVE_IN_ROOT"},
	{Name: "cgroup links", Status: sensor.OK, Message: "the kernel has bpf_link for cgroups"},
	{Name: "program type cgroup_sock_addr", Status: sensor.OK, Message: "the kernel has program type cgroup_sock_addr"},
	{Name: "program type cgroup_sock", Status: sensor.OK, Message: "the kernel has program type cgroup_sock"},
	{Name: "program type raw_tracepoint", Status: sensor.OK, Message: "the kernel has program type raw_tracepoint"},
	{Name: "hook cgroup/connect4", Status: sensor.OK, Message: "the kernel has hook cgroup/connect4"},
	{Name: "hook cgroup/connect6", Status: sensor.OK, Message: "the kernel has hook cgroup/connect6"},
	{Name: "hook cgroup/sendmsg4", Status: sensor.OK, Message: "the kernel has hook cgroup/sendmsg4"},
	{Name: "hook cgroup/sendmsg6", Status: sensor.OK, Message: "the kernel has hook cgroup/sendmsg6"},
	{Name: "hook cgroup/sock_create", Status: sensor.OK, Message: "the kernel has hook cgroup/sock_create"},
	{Name: "hook cgroup/sock_release", Status: sensor.OK, Message: "the kernel has hook cgroup/sock_release"},
	{Name: "map type ringbuf", Status: sensor.OK, Message: "the kernel has map type ringbuf"},
	{Name: "map type percpu_array", Status: sensor.OK, Message: "the kernel has map type percpu_array"},
	{Name: "map type hash", Status: sensor.OK, Message: "the kernel has map type hash"},
	{Name: "map type lru_hash", Status: sensor.OK, Message: "the kernel has map type lru_hash"},
	{Name: "map type array", Status: sensor.OK, Message: "the kernel has map type array"},
	{Name: "map type cgroup_array", Status: sensor.OK, Message: "the kernel has map type cgroup_array"},
	{Name: "map type sk_storage", Status: sensor.OK, Message: "the kernel has map type sk_storage"},
	{Name: "helper bpf_get_current_pid_tgid in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_current_pid_tgid"},
	{Name: "helper bpf_get_current_uid_gid in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_current_uid_gid"},
	{Name: "helper bpf_get_current_comm in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_current_comm"},
	{Name: "helper bpf_get_current_task in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_current_task"},
	{Name: "helper bpf_get_socket_cookie in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_socket_cookie"},
	{Name: "helper bpf_get_netns_cookie in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_netns_cookie"},
	{Name: "helper bpf_get_current_cgroup_id in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_get_current_cgroup_id"},
	{Name: "helper bpf_ktime_get_boot_ns in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_ktime_get_boot_ns"},
	{Name: "helper bpf_probe_read_kernel in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_probe_read_kernel"},
	{Name: "helper bpf_ringbuf_output in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_ringbuf_output"},
	{Name: "helper bpf_ringbuf_query in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_ringbuf_query"},
	{Name: "helper bpf_map_lookup_elem in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_map_lookup_elem"},
	{Name: "helper bpf_map_update_elem in cgroup_sock_addr", Status: sensor.OK, Message: "program type cgroup_sock_addr has helper bpf_map_update_elem"},
	{Name: "helper bpf_get_socket_cookie in cgroup_sock", Status: sensor.OK, Message: "program type cgroup_sock has helper bpf_get_socket_cookie"},
	{Name: "helper bpf_get_netns_cookie in cgroup_sock", Status: sensor.OK, Message: "program type cgroup_sock has helper bpf_get_netns_cookie"},
	{Name: "helper bpf_ktime_get_boot_ns in cgroup_sock", Status: sensor.OK, Message: "program type cgroup_sock has helper bpf_ktime_get_boot_ns"},
	{Name: "helper bpf_map_update_elem in cgroup_sock", Status: sensor.OK, Message: "program type cgroup_sock has helper bpf_map_update_elem"},
	{Name: "helper bpf_map_delete_elem in cgroup_sock", Status: sensor.OK, Message: "program type cgroup_sock has helper bpf_map_delete_elem"},
	{Name: "helper bpf_get_current_pid_tgid in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_get_current_pid_tgid"},
	{Name: "helper bpf_get_current_uid_gid in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_get_current_uid_gid"},
	{Name: "helper bpf_get_current_comm in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_get_current_comm"},
	{Name: "helper bpf_get_current_task in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_get_current_task"},
	{Name: "helper bpf_current_task_under_cgroup in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_current_task_under_cgroup"},
	{Name: "helper bpf_ktime_get_boot_ns in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_ktime_get_boot_ns"},
	{Name: "helper bpf_probe_read_kernel in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_probe_read_kernel"},
	{Name: "helper bpf_ringbuf_output in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_ringbuf_output"},
	{Name: "helper bpf_map_lookup_elem in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_map_lookup_elem"},
	{Name: "helper bpf_map_update_elem in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_map_update_elem"},
	{Name: "helper bpf_map_delete_elem in raw_tracepoint", Status: sensor.OK, Message: "program type raw_tracepoint has helper bpf_map_delete_elem"},
}

func TestProbeListsEveryFeatureInOrder(t *testing.T) {
	got, missing, _ := probe(fakeKernel{}, "/sys/fs/cgroup")
	if len(missing) != 0 {
		t.Fatalf("missing %v", missing)
	}
	if len(got) != len(allPresent) {
		t.Fatalf("%d checks: %+v", len(got), got)
	}
	for i := range allPresent {
		if got[i] != allPresent[i] {
			t.Errorf("check %d = %+v, want %+v", i, got[i], allPresent[i])
		}
	}
}

// Only nil and ErrNotSupported are answers; any other error of a probe
// counts as missing too, with what the probe said.
func TestProbeNamesWhatIsMissing(t *testing.T) {
	k := fakeKernel{missing: map[string]error{
		"CGroupSockAddr FnGetCurrentTask":        ebpf.ErrNotSupported,
		"RawTracepoint FnCurrentTaskUnderCgroup": ebpf.ErrNotSupported,
		"RingBuf":                                errors.New("operation not permitted"),
	}}
	got, missing, _ := probe(k, "/sys/fs/cgroup")
	want := []string{"map type ringbuf", "helper bpf_get_current_task in cgroup_sock_addr",
		"helper bpf_current_task_under_cgroup in raw_tracepoint"}
	if fmt.Sprint(missing) != fmt.Sprint(want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
	byName := map[string]sensor.Check{}
	for _, c := range got {
		byName[c.Name] = c
	}
	if c := byName["helper bpf_get_current_task in cgroup_sock_addr"]; c.Status != sensor.Fail ||
		c.Message != "program type cgroup_sock_addr lacks helper bpf_get_current_task" || c.Fix != kernelFix {
		t.Errorf("%+v", c)
	}
	if c := byName["helper bpf_get_current_task in raw_tracepoint"]; c.Status != sensor.OK {
		t.Errorf("a helper missing for one program type counts for the other: %+v", c)
	}
	if c := byName["map type ringbuf"]; c.Status != sensor.Fail || c.Message != "the probe for map type ringbuf failed: operation not permitted" ||
		c.Fix != kernelFix {
		t.Errorf("%+v", c)
	}
}

// A kernel with the program type cgroup_sock but without its hook
// sock_release (Linux 5.8) lacks the hook, and the sensor attaches
// nothing.
func TestProbeOnAKernelWithoutSockRelease(t *testing.T) {
	k := fakeKernel{missing: map[string]error{"CGroupSock CgroupInetSockRelease": ebpf.ErrNotSupported}}
	got, missing, _ := probe(k, "/sys/fs/cgroup")
	if fmt.Sprint(missing) != "[hook cgroup/sock_release]" {
		t.Fatalf("missing %v", missing)
	}
	for _, c := range got {
		if c.Name == "hook cgroup/sock_release" {
			if c.Status != sensor.Fail || c.Message != "the kernel lacks hook cgroup/sock_release" || c.Fix != kernelFix {
				t.Errorf("%+v", c)
			}
			return
		}
	}
	t.Fatal("no check of the hook sock_release")
}

// On a kernel without cgroup links, cilium/ebpf would attach the old way,
// whose programs outlive zoyyad; the probe names the missing links, so the
// sensor attaches nothing and doctor says why.
func TestProbeOnAKernelWithoutCgroupLinks(t *testing.T) {
	got, missing, _ := probe(fakeKernel{missing: map[string]error{"cgroup link": ebpf.ErrNotSupported}}, "/sys/fs/cgroup")
	if fmt.Sprint(missing) != "[cgroup links]" {
		t.Fatalf("missing %v", missing)
	}
	for _, c := range got {
		if c.Name != "cgroup links" {
			continue
		}
		if c.Status != sensor.Fail || c.Fix != kernelFix ||
			c.Message != "the kernel lacks bpf_link for cgroups: programs attached the old way would outlive zoyyad" {
			t.Errorf("%+v", c)
		}
		return
	}
	t.Fatalf("no check of cgroup links: %+v", got)
}

// The marks of the kernel's sockets are not needed to run: a kernel whose
// cgroup_sock_addr programs lack bpf_sk_storage_get still runs the sensor,
// without them. A probe that cannot tell counts as no marks too.
func TestProbeMarks(t *testing.T) {
	if err := probeMarks(fakeKernel{}); err != nil {
		t.Fatalf("a kernel with the helper: %v", err)
	}
	if err := probeMarks(fakeKernel{missing: map[string]error{"CGroupSockAddr FnSkStorageGet": ebpf.ErrNotSupported}}); !errors.Is(err, errNoMarks) {
		t.Fatalf("a kernel without the helper: %v", err)
	}
	err := probeMarks(fakeKernel{missing: map[string]error{"CGroupSockAddr FnSkStorageGet": errors.New("operation not permitted")}})
	if err == nil || errors.Is(err, errNoMarks) || err.Error() != "the probe for bpf_sk_storage_get in cgroup_sock_addr failed: operation not permitted" {
		t.Fatalf("a probe that failed: %v", err)
	}
	_, missing, _ := probe(fakeKernel{missing: map[string]error{"CGroupSockAddr FnSkStorageGet": ebpf.ErrNotSupported}}, "/sys/fs/cgroup")
	if len(missing) != 0 {
		t.Fatalf("the sensor would not run without marks: missing %v", missing)
	}
}

// A probe the kernel refuses (EPERM, EACCES) says nothing about the
// kernel: zoyyad lacks a capability. Those features are not missing, and
// the many refusals give one line whose fix names the capabilities.
func TestProbeTellsARefusalFromAMissingFeature(t *testing.T) {
	k := fakeKernel{missing: map[string]error{
		"CGroupSockAddr":                  fmt.Errorf("load program: %w", syscall.EPERM),
		"CGroupSock FnGetSocketCookie":    syscall.EACCES,
		"RawTracepoint FnProbeReadKernel": fmt.Errorf("probe: %w", syscall.EPERM),
	}}
	got, missing, denied := probe(k, "/sys/fs/cgroup")
	if len(missing) != 0 {
		t.Fatalf("missing %v: a refused probe is not a missing feature", missing)
	}
	if !denied {
		t.Fatal("not denied")
	}
	var fails []sensor.Check
	for _, c := range got {
		if c.Status != sensor.OK {
			fails = append(fails, c)
		}
	}
	if len(fails) != 1 {
		t.Fatalf("%d failed lines, want one: %+v", len(fails), fails)
	}
	c := fails[0]
	if c.Name != "permission" || c.Fix == kernelFix || strings.Contains(c.Fix, "Linux") ||
		!strings.Contains(c.Fix, "CAP_BPF") || !strings.Contains(c.Message, "not permitted") ||
		!strings.Contains(c.Message, "3 ") || strings.Contains(c.Message, "lacks") {
		t.Errorf("%+v", c)
	}
}

// When the probe stops the sensor, the sensor's programs line fails too,
// and the error does not blame the kernel for a refusal.
func TestAFailedProbeRecordsTheProgramsLine(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code out.Code
	}{
		{"missing", ebpf.ErrNotSupported, out.PlatformUnsupported},
		{"refused", syscall.EPERM, out.ServiceDenied},
	} {
		checks, err := startProbe(fakeKernel{missing: map[string]error{"CGroupSockAddr": tc.err}}, "/sys/fs/cgroup")
		var oe *out.Error
		if !errors.As(err, &oe) || oe.Code != string(tc.code) {
			t.Fatalf("%s: err %v, want %s", tc.name, err, tc.code)
		}
		if tc.name == "refused" && strings.Contains(err.Error(), "kernel") {
			t.Errorf("%s: %v blames the kernel", tc.name, err)
		}
		last := checks[len(checks)-1]
		if last.Name != sensor.ProgramsCheckName || last.Status != sensor.Fail {
			t.Errorf("%s: last line %+v, want a failed programs line", tc.name, last)
		}
	}
	checks, err := startProbe(fakeKernel{}, "/sys/fs/cgroup")
	if err != nil || len(checks) != len(allPresent) {
		t.Fatalf("all present: %v, %d checks", err, len(checks))
	}
}

// The programs line says only how the programs are now: a failure after a
// good start replaces the passing line, and a good start after a failure
// replaces the failed one. Other lines stay as they were.
func TestTheProgramsLineIsOnlyTheCurrentOne(t *testing.T) {
	up := sensor.Check{Name: sensor.ProgramsCheckName, Status: sensor.OK, Message: "up"}
	down := programsDownCheck(errors.New("gone"))
	other := sensor.Check{Name: "pin folder", Status: sensor.OK}
	checks := mergeChecks(nil, other, up)
	checks = mergeChecks(checks, down)
	if len(checks) != 2 || checks[0] != other || checks[1] != down {
		t.Fatalf("after the fall %+v", checks)
	}
	checks = mergeChecks(checks, up)
	if len(checks) != 2 || checks[1] != up {
		t.Fatalf("after the restart %+v", checks)
	}
}
