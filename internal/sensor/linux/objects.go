// Package linux is the sensor of zoyyad on Linux: eBPF programs on the
// cgroup tree see each outgoing connect, programs on the scheduler's
// tracepoints record each exec and fork, and the daemon turns what the
// kernel recorded into an event with a proven program or an unknown one,
// and its parents.
//
// This step only observes. Every connect program returns 1 (allow) on its
// one exit, so neither a fault here nor the end of zoyyad changes the
// network.
package linux

import (
	"bytes"
	"embed"
	"fmt"

	"github.com/cilium/ebpf"
)

// objects holds the eBPF objects built from bpf/ by `make ebpf`. The folder
// always holds its NOTICE, so a build without the objects still compiles,
// and the sensor then answers PLATFORM_UNSUPPORTED.
//
//go:embed objects
var objects embed.FS

// sensorObject is the object of the sensor's programs, little-endian, for
// amd64 and arm64.
const sensorObject = "objects/sensor.bpf.o"

// attachments are the connect programs of the object and their hooks.
var attachments = []struct {
	name   string
	attach ebpf.AttachType
}{
	{"zoyya_connect4", ebpf.AttachCGroupInet4Connect},
	{"zoyya_connect6", ebpf.AttachCGroupInet6Connect},
}

// tracepoints are the process programs of the object and the scheduler's
// tracepoints they attach to.
var tracepoints = []struct {
	name, tracepoint string
}{
	{"zoyya_exec", "sched_process_exec"},
	{"zoyya_fork", "sched_process_fork"},
	{"zoyya_exit", "sched_process_exit"},
}

// loadSpec reads the embedded object. A missing object matches
// fs.ErrNotExist.
func loadSpec() (*ebpf.CollectionSpec, error) {
	b, err := objects.ReadFile(sensorObject)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", sensorObject, err)
	}
	return spec, nil
}

// typeOnlySection is the data section of the two globals the object has,
// which only put the record types into its BTF for the layout tests.
const typeOnlySection = ".bss"

// collectionSpec is the object as zoyyad loads it: without the section
// that only carries a type, and without the variables in it. NewCollection
// loads every variable, and one whose section map is gone stops the load.
func collectionSpec() (*ebpf.CollectionSpec, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	delete(spec.Maps, typeOnlySection)
	for name, v := range spec.Variables {
		if v.SectionName == typeOnlySection {
			delete(spec.Variables, name)
		}
	}
	return spec, nil
}
