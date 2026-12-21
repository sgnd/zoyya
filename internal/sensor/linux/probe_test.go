package linux

import (
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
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
func (k fakeKernel) ProgramType(t ebpf.ProgramType) error { return k.answer(t.String()) }
func (k fakeKernel) MapType(t ebpf.MapType) error         { return k.answer(t.String()) }
func (k fakeKernel) Helper(t ebpf.ProgramType, fn asm.BuiltinFunc) error {
	return k.answer(fmt.Sprintf("%v %v", t, fn))
}

// The probes, in order, on a kernel that has every feature.
var allPresent = []sensor.Check{
	{Name: "cgroup v2", OK: true, Message: "/sys/fs/cgroup is a cgroup v2 tree"},
	{Name: "kernel BTF", OK: true, Message: "the kernel describes its types (/sys/kernel/btf/vmlinux)"},
	{Name: "openat2", OK: true, Message: "the kernel has openat2 with RESOLVE_IN_ROOT"},
	{Name: "program type cgroup_sock_addr", OK: true, Message: "the kernel has program type cgroup_sock_addr"},
	{Name: "map type ringbuf", OK: true, Message: "the kernel has map type ringbuf"},
	{Name: "helper bpf_get_current_pid_tgid", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_current_pid_tgid"},
	{Name: "helper bpf_get_current_uid_gid", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_current_uid_gid"},
	{Name: "helper bpf_get_current_comm", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_current_comm"},
	{Name: "helper bpf_get_current_task", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_current_task"},
	{Name: "helper bpf_get_socket_cookie", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_socket_cookie"},
	{Name: "helper bpf_get_current_cgroup_id", OK: true, Message: "program type cgroup_sock_addr has helper bpf_get_current_cgroup_id"},
	{Name: "helper bpf_probe_read_kernel", OK: true, Message: "program type cgroup_sock_addr has helper bpf_probe_read_kernel"},
	{Name: "helper bpf_ringbuf_output", OK: true, Message: "program type cgroup_sock_addr has helper bpf_ringbuf_output"},
}

func TestProbeListsEveryFeatureInOrder(t *testing.T) {
	got, missing := probe(fakeKernel{}, "/sys/fs/cgroup")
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
		"CGroupSockAddr FnGetCurrentTask": ebpf.ErrNotSupported,
		"RingBuf":                         errors.New("operation not permitted"),
	}}
	got, missing := probe(k, "/sys/fs/cgroup")
	want := []string{"map type ringbuf", "helper bpf_get_current_task"}
	if fmt.Sprint(missing) != fmt.Sprint(want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
	byName := map[string]sensor.Check{}
	for _, c := range got {
		byName[c.Name] = c
	}
	if c := byName["helper bpf_get_current_task"]; c.OK || c.Message != "program type cgroup_sock_addr lacks helper bpf_get_current_task" ||
		c.Fix != kernelFix {
		t.Errorf("%+v", c)
	}
	if c := byName["map type ringbuf"]; c.OK || c.Message != "the probe for map type ringbuf failed: operation not permitted" ||
		c.Fix != kernelFix {
		t.Errorf("%+v", c)
	}
}
