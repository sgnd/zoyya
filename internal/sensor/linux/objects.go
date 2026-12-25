// Package linux is the sensor of zoyyad on Linux: eBPF programs on the
// cgroup tree see each outgoing connect, each UDP send with an address,
// and each socket's life, programs on the scheduler's tracepoints record
// each exec and fork, an iterator lists the kernel's UDP sockets no hook
// saw, programs on each packet to or from port 53 copy the DNS messages,
// a program on unix_stream_sendmsg copies what a local resolver and the
// programs that ask it send each other over varlink, and the daemon turns what the kernel recorded into an event with a
// proven program or an unknown one, its parents, and the host names DNS
// answers gave for its address.
//
// This step only observes. Every program on the cgroup tree has one exit.
// The socket programs and the DNS ingress program return 1 (allow) there.
// The connect and send programs return the verdict of the fail map, which
// denies only when the map says fail-closed and zoyyad's heartbeat in it
// is older than 3 seconds, and of the standing deny map; the egress
// program drops an ICMP packet the standing deny map denies. This build
// writes only fail-open (failAction) and keeps the standing deny map empty
// (syncStanding with nil), so neither a fault here nor the end of zoyyad
// changes the network.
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

// attachments are the programs of the object that the sensor attaches to
// the cgroup tree, their type, their hook and its kernel name.
var attachments = []struct {
	name   string
	typ    ebpf.ProgramType
	attach ebpf.AttachType
	hook   string
}{
	{"zoyya_connect4", ebpf.CGroupSockAddr, ebpf.AttachCGroupInet4Connect, "cgroup/connect4"},
	{"zoyya_connect6", ebpf.CGroupSockAddr, ebpf.AttachCGroupInet6Connect, "cgroup/connect6"},
	{"zoyya_sendmsg4", ebpf.CGroupSockAddr, ebpf.AttachCGroupUDP4Sendmsg, "cgroup/sendmsg4"},
	{"zoyya_sendmsg6", ebpf.CGroupSockAddr, ebpf.AttachCGroupUDP6Sendmsg, "cgroup/sendmsg6"},
	{"zoyya_sock_create", ebpf.CGroupSock, ebpf.AttachCGroupInetSockCreate, "cgroup/sock_create"},
	{"zoyya_sock_release", ebpf.CGroupSock, ebpf.AttachCgroupInetSockRelease, "cgroup/sock_release"},
}

// dnsAttachments are the DNS programs, which the sensor loads and attaches
// on its own, after the others: host names are optional, so a kernel that
// refuses them leaves the rest running.
var dnsAttachments = []struct {
	name   string
	typ    ebpf.ProgramType
	attach ebpf.AttachType
	hook   string
}{
	{"zoyya_dns_out", ebpf.CGroupSKB, ebpf.AttachCGroupInetEgress, "cgroup_skb/egress"},
	{"zoyya_dns_in", ebpf.CGroupSKB, ebpf.AttachCGroupInetIngress, "cgroup_skb/ingress"},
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
