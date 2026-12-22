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

// sweepEvery is how often the sensor removes the exec entries of processes
// that are gone.
const sweepEvery = time.Hour

// Options set up a sensor.
type Options struct {
	// Cgroup is the cgroup v2 folder whose processes, and those below it, the
	// sensor sees. "" is the root: every process of the system.
	Cgroup string
}

// Sensor sees each outgoing connect, each UDP send with an address, and the
// life of each TCP and UDP socket, of the processes in its cgroup.
type Sensor struct {
	cgroup string

	mu     sync.Mutex
	checks []sensor.Check
	host   *procHost // set once the host is open: then the btrfs line is known
	rootFS bool      // the root file system is btrfs
	live   *liveMaps // the counts, while the programs are attached
}

// liveMaps are the maps of the object that Checks and Socket read.
type liveMaps struct {
	connLost, procLost *ebpf.Map
	sendSkipped        *ebpf.Map
	execMisses         *ebpf.Map
	execShareUID       *ebpf.Map
	sockMap, execMap   *ebpf.Map
	seedMissed         uint64 // processes the seed could not write to the exec map
}

// execCheck reads the counts of processes without an exec record.
func (m *liveMaps) execCheck() sensor.Check {
	full, ferr := perCPUSum(m.execMisses, missFull)
	share, serr := perCPUSum(m.execMisses, missShare)
	var uid uint32
	uerr := m.execShareUID.Lookup(uint32(0), &uid)
	return execCheck(full+m.seedMissed, share, uid, errors.Join(ferr, serr, uerr))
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
// programs are attached, how many records were lost or, for sends, left
// off a ring over half full, how many processes
// have no exec record while they are, and whether programs are on btrfs.
func (s *Sensor) Checks() []sensor.Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	checks := slices.Clone(s.checks)
	if m := s.live; m != nil {
		// Under the lock: Run closes the maps only after it took them away
		// from here.
		checks = append(checks, lostCheck(perCPUSum(m.connLost, 0)), lostProcCheck(perCPUSum(m.procLost, 0)),
			sendSkippedCheck(perCPUSum(m.sendSkipped, 0)), m.execCheck())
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
	s.addChecks(sensor.Check{Name: "programs", Message: "the sensor's programs do not run: " + err.Error(),
		Fix: "put right the cause named here, then restart zoyyad"})
	return err
}

// objectMaps are the maps of the object the daemon uses.
type objectMaps struct {
	events, cgroup           *ebpf.Map
	connLost, procLost       *ebpf.Map
	sendSkipped              *ebpf.Map
	execMap, execUIDs        *ebpf.Map
	execMisses, execShareUID *ebpf.Map
	sockMap                  *ebpf.Map
}

func mapsOf(coll *ebpf.Collection) (objectMaps, error) {
	m := objectMaps{}
	for name, dst := range map[string]**ebpf.Map{
		"events": &m.events, "sensor_cgroup": &m.cgroup, connLostMap: &m.connLost, procLostMap: &m.procLost,
		execMapName: &m.execMap, execAccountsName: &m.execUIDs, execMissesName: &m.execMisses, execShareUIDName: &m.execShareUID,
		sockMapName: &m.sockMap, sendSkippedMap: &m.sendSkipped,
	} {
		if *dst = coll.Maps[name]; *dst == nil {
			return m, fmt.Errorf("the eBPF object has no map %s", name)
		}
	}
	return m, nil
}

// Run probes the kernel, loads the programs, attaches the process programs
// to the scheduler's tracepoints, writes an exec entry for each process that
// runs already, attaches the programs of the cgroup tree, and gives each
// connect and send to sink, with its program, the program's hash when it is
// known, and its parents, until ctx ends. A missing feature or an object the
// kernel refuses is PLATFORM_UNSUPPORTED, and nothing is attached. The
// programs are not pinned: they end with this process. The programs of the
// cgroup tree allow everything, so their end changes nothing on the
// network.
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
			"the kernel refused the sensor's programs: %v", err))
	}
	defer coll.Close()
	m, err := mapsOf(coll)
	if err != nil {
		return s.failed(err)
	}
	host, err := openProcHost()
	if err != nil {
		return s.failed(err)
	}
	defer host.Close()
	s.mu.Lock()
	s.host, s.rootFS = host, host.rootOnBtrfs()
	s.mu.Unlock()
	cg, err := os.Open(s.cgroup)
	if err != nil {
		return s.failed(fmt.Errorf("opening %s: %w", s.cgroup, err))
	}
	defer cg.Close() // a link holds the cgroup itself, and so does the map
	if err := m.cgroup.Put(uint32(0), uint32(cg.Fd())); err != nil {
		return s.failed(fmt.Errorf("giving the programs the cgroup %s: %w", s.cgroup, err))
	}
	rd, err := ringbuf.NewReader(m.events)
	if err != nil {
		return s.failed(fmt.Errorf("reading the ring: %w", err))
	}
	defer rd.Close()
	tps, err := attachTracepoints(coll)
	if err != nil {
		return s.failed(err)
	}
	defer closeLinks(tps)
	// The hash workers run until Run returns, before the host closes.
	hashCtx, stopHashes := context.WithCancel(ctx)
	var hashWG sync.WaitGroup
	hashWG.Go(func() { host.hashes.run(hashCtx, hashWorkers) })
	defer func() {
		stopHashes()
		hashWG.Wait()
	}()
	table := bpfExecMap{entries: m.execMap, accounts: m.execUIDs}
	lineage := sensor.NewLineage(sensor.LineageSize)
	missed, err := seed(host, table, lineage)
	if err != nil {
		return s.failed(err)
	}
	// A sweep that fails leaves entries of ended processes, which cost room
	// only; the doctor line of the exec records shows a map that fills, and
	// the next sweep tries again.
	_, _ = sweep(host, table)
	links, err := attach(coll, cg)
	if err != nil {
		return s.failed(err)
	}
	defer closeLinks(links)
	s.mu.Lock()
	s.live = &liveMaps{connLost: m.connLost, procLost: m.procLost, sendSkipped: m.sendSkipped, execMisses: m.execMisses,
		execShareUID: m.execShareUID, sockMap: m.sockMap, execMap: m.execMap, seedMissed: missed}
	s.mu.Unlock()
	defer func() { // before coll.Close closes the maps
		s.mu.Lock()
		s.live = nil
		s.mu.Unlock()
	}()
	sweepCtx, stopSweep := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { sweepUntil(sweepCtx, sweepEvery, host, table) })
	defer func() { // before the host and the maps close
		stopSweep()
		wg.Wait()
	}()
	s.addChecks(sensor.Check{Name: "programs", Status: sensor.OK, Message: "the sensor's programs see every process in " + s.cgroup})
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()
	recs := &records{host: host, lineage: lineage, sink: sink, procLost: func() (uint64, error) { return perCPUSum(m.procLost, 0) }}
	return s.read(rd, recs)
}

// sweepUntil sweeps the exec map every interval until ctx ends.
func sweepUntil(ctx context.Context, every time.Duration, p procs, t execTable) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_, _ = sweep(p, t) // as at start: a failed sweep costs room only
		}
	}
}

// attach attaches each program of attachments to cgroup as a bpf_link, which ends
// with this process. Unlike link.AttachCgroup, link.AttachRawLink never
// falls back to the old attach, whose programs outlive zoyyad. On an error
// nothing stays attached.
func attach(coll *ebpf.Collection, cg *os.File) (links []link.Link, err error) {
	defer func() {
		if err != nil {
			closeLinks(links)
		}
	}()
	for _, a := range attachments {
		p := coll.Programs[a.name]
		if p == nil {
			return links, fmt.Errorf("the eBPF object has no program %s", a.name)
		}
		l, aerr := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: p, Attach: a.attach})
		if aerr != nil {
			return links, fmt.Errorf("attaching %s to %s: %w", a.name, cg.Name(), aerr)
		}
		links = append(links, l)
	}
	return links, nil
}

// attachTracepoints attaches each process program to its raw tracepoint.
// The attachment ends with this process. On an error nothing stays
// attached.
func attachTracepoints(coll *ebpf.Collection) (links []link.Link, err error) {
	defer func() {
		if err != nil {
			closeLinks(links)
		}
	}()
	for _, tp := range tracepoints {
		p := coll.Programs[tp.name]
		if p == nil {
			return links, fmt.Errorf("the eBPF object has no program %s", tp.name)
		}
		l, terr := link.AttachRawTracepoint(link.RawTracepointOptions{Name: tp.tracepoint, Program: p})
		if terr != nil {
			return links, fmt.Errorf("attaching %s to the tracepoint %s: %w", tp.name, tp.tracepoint, terr)
		}
		links = append(links, l)
	}
	return links, nil
}

func closeLinks(links []link.Link) {
	for _, l := range links {
		_ = l.Close() // the programs only allow and record: a link that fails to close changes nothing on the network
	}
}

// read hands each record of the ring to recs until the reader is closed.
// The object and this decoder ship together, so a record it cannot read is
// a fault of the build and ends the sensor.
func (s *Sensor) read(rd *ringbuf.Reader, recs *records) error {
	var rec ringbuf.Record
	for {
		if err := rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return s.failed(fmt.Errorf("reading the ring: %w", err))
		}
		if err := recs.handle(rec.RawSample, time.Now()); err != nil {
			return s.failed(err)
		}
	}
}

// errNotRunning: the sensor's programs are not attached, so the kernel
// holds no socket for it.
var errNotRunning = errors.New("the sensor's programs do not run")

// Socket is what the kernel holds of the socket with cookie, and false
// when it holds nothing: the socket was released, is not TCP or UDP, was
// made outside the cgroup tree and never connected in it, or the LRU
// dropped it. The program of its last connect is proven at the call. Its
// event has no parents and no time of day: the sensor's reader owns the
// lineage, and the kernel's time is in ns since boot.
func (s *Sensor) Socket(cookie uint64) (sensor.Socket, bool, error) {
	var (
		e       sockEntry
		x       execEntry
		hasExec bool
	)
	s.mu.Lock()
	m, host := s.live, s.host
	if m == nil {
		s.mu.Unlock()
		return sensor.Socket{}, false, errNotRunning
	}
	// Under the lock: Run closes the maps only after it took them away
	// from here. The proof below reads /proc, so it runs after the lock.
	err := m.sockMap.Lookup(cookie, &e)
	if err == nil && e.Last.Time != 0 {
		xerr := m.execMap.Lookup(execKey{Start: e.Last.StartBoottime / sensor.TickNS, Tgid: e.Last.Tgid}, &x)
		hasExec = xerr == nil
		if xerr != nil && !errors.Is(xerr, ebpf.ErrKeyNotExist) {
			err = xerr
		}
	}
	s.mu.Unlock()
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return sensor.Socket{}, false, nil
	}
	if err != nil {
		return sensor.Socket{}, false, err
	}
	var exec *execEntry
	if hasExec {
		exec = &x
	}
	sock, err := socketOf(host, cookie, e, exec)
	return sock, err == nil, err
}
