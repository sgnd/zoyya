package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
)

// rootCgroup is where cgroup v2 is mounted: programs attached there see
// every process of the system.
const rootCgroup = "/sys/fs/cgroup"

// attachments are the programs of the object and their hooks.
var attachments = []struct {
	name   string
	attach ebpf.AttachType
}{
	{"zoyya_connect4", ebpf.AttachCGroupInet4Connect},
	{"zoyya_connect6", ebpf.AttachCGroupInet6Connect},
}

// Options set up a sensor.
type Options struct {
	// Cgroup is the cgroup v2 folder whose processes, and those below it, the
	// sensor sees. "" is the root: every process of the system.
	Cgroup string
}

// Sensor sees each outgoing connect of the processes in its cgroup.
type Sensor struct {
	cgroup string

	mu     sync.Mutex
	checks []sensor.Check
	host   *procHost // set once the host is open: then the btrfs line is known
	rootFS bool      // the root file system is btrfs
	lost   *ebpf.Map // the count of lost records, while the programs are attached
}

// New makes a sensor. Nothing is probed or loaded until Run.
func New(o Options) *Sensor {
	cg := o.Cgroup
	if cg == "" {
		cg = rootCgroup
	}
	return &Sensor{cgroup: cg}
}

// Checks returns what the sensor found so far: the probes, whether the
// programs are attached, how many records were lost while they are, and
// whether programs are on btrfs.
func (s *Sensor) Checks() []sensor.Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	checks := slices.Clone(s.checks)
	if s.lost != nil {
		// Under the lock: Run closes the map only after it took the map
		// away from here.
		checks = append(checks, lostCheck(lostRecords(s.lost)))
	}
	if s.host != nil {
		checks = append(checks, btrfsCheck(s.rootFS, s.host.btrfsSeen.Load()))
	}
	return checks
}

func (s *Sensor) addChecks(c ...sensor.Check) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checks = append(s.checks, c...)
}

// failed records why the programs do not run, and returns err.
func (s *Sensor) failed(err error) error {
	s.addChecks(sensor.Check{Name: "programs", Message: "the connect programs do not run: " + err.Error(),
		Fix: "put right the cause named here, then restart zoyyad"})
	return err
}

// Run probes the kernel, loads and attaches the connect programs, and gives
// each connect to sink until ctx ends. A missing feature or an object the
// kernel refuses is PLATFORM_UNSUPPORTED, and nothing is attached. The
// programs are not pinned: they end with this process. They allow every
// connect, so their end changes nothing on the network.
func (s *Sensor) Run(ctx context.Context, sink sensor.Sink) error {
	checks, missing := probe(runningKernel{}, s.cgroup)
	s.addChecks(checks...)
	if len(missing) > 0 {
		return out.Errf(out.PlatformUnsupported, "run `zoyya doctor` to see what the kernel lacks",
			"the sensor cannot run on this kernel: it lacks %s", strings.Join(missing, ", "))
	}
	spec, err := collectionSpec()
	if errors.Is(err, fs.ErrNotExist) {
		return s.failed(out.Errf(out.PlatformUnsupported, "install a release build of zoyya",
			"this build of zoyyad has no eBPF objects"))
	}
	if err != nil {
		return s.failed(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return s.failed(out.Errf(out.PlatformUnsupported, "run `zoyya doctor` to see what the kernel lacks",
			"the kernel refused the connect programs: %v", err))
	}
	defer coll.Close()
	lost := coll.Maps[lostMap]
	if lost == nil {
		return s.failed(fmt.Errorf("the eBPF object has no map %s", lostMap))
	}
	host, err := openProcHost()
	if err != nil {
		return s.failed(err)
	}
	defer host.Close()
	s.mu.Lock()
	s.host, s.rootFS = host, host.rootOnBtrfs()
	s.mu.Unlock()
	rd, err := ringbuf.NewReader(coll.Maps["conn"])
	if err != nil {
		return s.failed(fmt.Errorf("reading the ring: %w", err))
	}
	defer rd.Close()
	links, err := attach(coll, s.cgroup)
	if err != nil {
		return s.failed(err)
	}
	defer closeLinks(links)
	s.mu.Lock()
	s.lost = lost
	s.mu.Unlock()
	defer func() { // before coll.Close closes the map
		s.mu.Lock()
		s.lost = nil
		s.mu.Unlock()
	}()
	s.addChecks(sensor.Check{Name: "programs", Status: sensor.OK, Message: "the connect programs see every process in " + s.cgroup})
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()
	return s.read(rd, host, sink)
}

// attach attaches each program to cgroup as a bpf_link, which ends with
// this process. Unlike link.AttachCgroup, link.AttachRawLink never falls
// back to the old attach, whose programs outlive zoyyad. On an error
// nothing stays attached.
func attach(coll *ebpf.Collection, cgroup string) (links []link.Link, err error) {
	cg, err := os.Open(cgroup)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", cgroup, err)
	}
	defer cg.Close() // a link holds the cgroup itself
	defer func() {
		if err != nil {
			closeLinks(links)
		}
	}()
	for _, a := range attachments {
		l, aerr := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: coll.Programs[a.name], Attach: a.attach})
		if aerr != nil {
			return links, fmt.Errorf("attaching %s to %s: %w", a.name, cgroup, aerr)
		}
		links = append(links, l)
	}
	return links, nil
}

func closeLinks(links []link.Link) {
	for _, l := range links {
		_ = l.Close() // the programs only allow: a link that fails to close changes nothing on the network
	}
}

// lostRecords sums the per-CPU counts of the map of lost records.
func lostRecords(m *ebpf.Map) (uint64, error) {
	var perCPU []uint64
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return 0, err
	}
	var n uint64
	for _, c := range perCPU {
		n += c
	}
	return n, nil
}

// read gives each record of the ring to sink, with its program proven or
// unknown, until the reader is closed. The object and this decoder ship
// together, so a record it cannot read is a fault of the build and ends the
// sensor.
func (s *Sensor) read(rd *ringbuf.Reader, host sensor.Host, sink sensor.Sink) error {
	var rec ringbuf.Record
	for {
		if err := rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return s.failed(fmt.Errorf("reading the ring: %w", err))
		}
		r, err := decodeRecord(rec.RawSample)
		if err != nil {
			return s.failed(err)
		}
		ev := r.event
		ev.Seen = time.Now()
		ev.Program = sensor.Identify(host, r.kernel)
		sink.Observe(ev)
	}
}
