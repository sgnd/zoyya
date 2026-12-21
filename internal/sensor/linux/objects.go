// Package linux is the sensor of zoyyad on Linux: eBPF programs on the
// cgroup tree see each outgoing connect, and the daemon turns what the
// kernel recorded into an event with a proven program or an unknown one.
//
// This step only observes. Every program returns 1 (allow) on its one exit,
// so neither a fault here nor the end of zoyyad changes the network.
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

// connectObject is the object of the connect programs, little-endian, for
// amd64 and arm64.
const connectObject = "objects/connect.bpf.o"

// loadSpec reads the embedded object. A missing object matches
// fs.ErrNotExist.
func loadSpec() (*ebpf.CollectionSpec, error) {
	b, err := objects.ReadFile(connectObject)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", connectObject, err)
	}
	return spec, nil
}
