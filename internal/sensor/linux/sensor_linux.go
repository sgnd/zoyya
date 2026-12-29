package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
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
	// Netns is the cookie of the network namespace whose sockets alone give
	// host names. 0 is zoyyad's own, which must be the host's (pid 1's).
	Netns uint64
	// Resolvers are the addresses whose DNS answers give host names. nil:
	// the resolvers the machine is configured to use, read again every
	// 30 seconds.
	Resolvers []netip.Addr
	// Found are findings made before the sensor runs, such as the pin
	// folder's, which Checks lists first.
	Found []sensor.Check
	// Pins is the pin folder, root's with mode 0700 in the bpf file
	// system (MakePinFolder): the links and the maps of pinnedMaps are
	// pinned there, so the programs stay attached and those maps keep
	// their entries while zoyyad restarts or upgrades. "" pins nothing:
	// the programs end with zoyyad, and its maps with them.
	Pins string
	// Accounts names the person each uid counts as for the DNS budget and
	// the queue's lanes; nil:
	// the system's /etc/passwd and /etc/subuid.
	Accounts *account.Table
	// Queue runs the queue: the nft table inet zoyya sends each new
	// outgoing flow of the host's network namespace to zoyyad, which joins
	// it to its socket and program and sends the verdict of the sink when it
	// is a sensor.Decider, else accept; a sink that is a
	// sensor.DropLogger gets each flow it drops. Its sockets and those of
	// zoyyad's own cgroup skip it.
	Queue bool
	// Log gets the lines of the queue's end, restarts and refused switches,
	// with the error, the mode's fail state and the errno; nil: stderr,
	// which is zoyyad's journal.
	Log io.Writer
	// queue sets up the queue of a test: its namespace, the cgroup that
	// skips it, and a callback on each join.
	queue queueOptions
}

// Sensor sees each outgoing connect, each UDP send with an address, and the
// life of each TCP and UDP socket, of the processes in its cgroup, with the
// host names DNS answers gave for the address.
type Sensor struct {
	cgroup    string
	netns     uint64
	resolvers []netip.Addr
	pins      *pinFolders // nil: nothing is pinned
	accounts  *account.Table
	// beforeRetire runs once the new links are attached and pinned, before
	// the older ones are removed; an error ends Run there, as a crash
	// would. Only tests set it.
	beforeRetire func() error

	mu     sync.Mutex
	checks []sensor.Check
	host   *procHost // set once the host is open: then the btrfs line is known
	rootFS bool      // the root file system is btrfs
	// btrfsTypes: the programs found btrfs's types, so they record the
	// device of a subvolume as stat gives it.
	btrfsTypes bool
	live       *liveMaps // the counts, while the programs are attached
	// names takes the DNS packets, and namesOff is why no connection gets
	// a name; both are set once the programs run.
	names    *names.Tracker
	namesOff error
	// resolverOff is why the resolver program does not run while a local
	// resolver's account exists (dnsReader.resolverOff).
	resolverOff error

	// policy tells the fail state of the mode in force, which the fail map
	// holds; nil: the open one. Run sets it from its sink.
	policy sensor.FailPolicy
	// armed is closed once the fail state is in force (Armed).
	armed   chan struct{}
	armOnce sync.Once

	queue      *queueOptions // nil: no queue
	queueStats queueStats
	// queueDown is set from the end of a queue that ran until a queue runs
	// again; in a strict mode Beat then writes the drop state.
	queueDown atomic.Bool
	// queueAbsent is set when the queue never started in this Run: in a
	// strict mode Beat then writes the drop state too, but does not fail,
	// since a restart cannot bring a part the kernel lacks.
	queueAbsent atomic.Bool
	// log gets the queue's end, restart and refusals, for the journal.
	log io.Writer
	// sends are the recent sends with an address, for the queue's join.
	sends *sends
	// closeNow takes the requests of CloseFull while a queue follows the
	// mode; nil while none does.
	closeNow atomic.Pointer[chan closeRequest]
}

// liveMaps are the maps of the object that Checks, Socket, KernelSockets
// and LastLoss read.
type liveMaps struct {
	connLost, procLost  *ebpf.Map
	connLostTime        *ebpf.Map
	sendSkipped         *ebpf.Map
	execMisses          *ebpf.Map
	execShareUID        *ebpf.Map
	sockMap, execMap    *ebpf.Map
	sockDropped         *ebpf.Map
	udpReleased         *ebpf.Map
	unmarkedFull        *ebpf.Map
	dnsLost, dnsDropped *ebpf.Map
	fail                *ebpf.Map  // Beat writes it
	failDNS             *ebpf.Map  // Beat writes it, at most every resolversEvery
	failDNSAt           time.Time  // when Beat last wrote failDNS
	kernelUDP           *link.Iter // nil where the iterator is not loaded
	seedMissed          uint64     // processes the seed could not write to the exec map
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
	s := &Sensor{cgroup: cg, netns: o.Netns, resolvers: o.Resolvers, checks: slices.Clone(o.Found), accounts: o.Accounts}
	if s.accounts == nil {
		s.accounts = account.System()
	}
	if o.Pins != "" {
		p := newPinFolders(o.Pins, layoutVersion)
		s.pins = &p
	}
	s.sends = newSends(decisionDeadline)
	s.log = o.Log
	if s.log == nil {
		s.log = os.Stderr
	}
	s.armed = make(chan struct{})
	if o.Queue {
		q := o.queue
		s.queue = &q
		s.queueStats.off = errQueueNotStarted
	}
	return s
}

// Checks returns what the sensor found so far: the probes, whether the
// programs are attached, whether they can tell the kernel's own sockets,
// how many records were lost or, for sends, left off a ring over half
// full, how many processes have no exec record while they are, whether
// programs on btrfs are proven, and how often a program replaced while it
// ran stayed unknown, where host names come from and how many DNS packets
// gave none, and how many DNS records were lost.
func (s *Sensor) Checks() []sensor.Check {
	f := s.failState() // before mu: failState takes it too
	s.mu.Lock()
	defer s.mu.Unlock()
	checks := slices.Clone(s.checks)
	if m := s.live; m != nil {
		// Under the lock: Run closes the maps only after it took them away
		// from here.
		checks = append(checks, lostCheck(perCPUSum(m.connLost, 0)), lostProcCheck(perCPUSum(m.procLost, 0)),
			sendSkippedCheck(perCPUSum(m.sendSkipped, 0)), m.execCheck(), dnsLostCheck(perCPUSum(m.dnsLost, 0)),
			sockDroppedCheck(perCPUSum(m.sockDropped, 0)))
	}
	if s.names != nil {
		gave, ign := s.names.Counts()
		var dropped kernelDrops
		if m := s.live; m != nil {
			dropped.notResolver, _ = perCPUSum(m.dnsDropped, dnsDropNotResolver)
			dropped.over, _ = perCPUSum(m.dnsDropped, dnsDropOver)
		}
		checks = append(checks, namesCheck(s.namesOff, s.names.Resolvers(), gave, ign, dropped))
		if s.namesOff == nil {
			byWhy, others := s.names.Losses().Counts()
			checks = append(checks, completeCheck(byWhy, others, s.resolverOff))
		}
	}
	if s.queue != nil {
		checks = append(checks, downCheck(s.queueStats.check(), s.queueDown.Load(), f))
	}
	checks = append(checks, failGapChecks(service.WatchdogTimeout)...)
	if s.host != nil {
		checks = append(checks, btrfsCheck(s.rootFS, s.host.btrfsSeen.Load(), s.btrfsTypes),
			replacedCheck(s.host.proofs.Counts()))
	}
	return checks
}

func (s *Sensor) addChecks(c ...sensor.Check) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checks = mergeChecks(s.checks, c...)
}

// failed records why the programs do not run, and returns err.
func (s *Sensor) failed(err error) error {
	s.addChecks(programsDownCheck(err))
	return err
}

// objectMaps are the maps of the object the daemon uses.
type objectMaps struct {
	events, cgroup           *ebpf.Map
	connLost, procLost       *ebpf.Map
	connLostTime             *ebpf.Map
	sendSkipped              *ebpf.Map
	execMap, execUIDs        *ebpf.Map
	execMisses, execShareUID *ebpf.Map
	sockMap, sockBytes       *ebpf.Map
	sockDropped, udpReleased *ebpf.Map
	kernelMarks, unmarked    *ebpf.Map
	unmarkedFull             *ebpf.Map
	dnsEvents, dnsLost       *ebpf.Map
	dnsResolvers, dnsFilter  *ebpf.Map
	dnsDropped               *ebpf.Map
	dnsAccounts, dnsOther    *ebpf.Map
	dnsBig, dnsOwners        *ebpf.Map
	resolverUIDs             *ebpf.Map
	fail, failDNS            *ebpf.Map
	standing4, standing6     *ebpf.Map
}

func mapsOf(coll *ebpf.Collection) (objectMaps, error) {
	m := objectMaps{}
	for name, dst := range map[string]**ebpf.Map{
		"events": &m.events, "sensor_cgroup": &m.cgroup, connLostMap: &m.connLost, procLostMap: &m.procLost,
		connLostTimeMap: &m.connLostTime,
		execMapName:     &m.execMap, execAccountsName: &m.execUIDs, execMissesName: &m.execMisses, execShareUIDName: &m.execShareUID,
		sockMapName: &m.sockMap, sockBytesName: &m.sockBytes, sendSkippedMap: &m.sendSkipped,
		sockDroppedName: &m.sockDropped, udpReleasedName: &m.udpReleased,
		kernelMarksName: &m.kernelMarks, unmarkedName: &m.unmarked, unmarkedFullName: &m.unmarkedFull,
		dnsEventsMap: &m.dnsEvents, dnsLostMap: &m.dnsLost, failMapName: &m.fail, failDNSMapName: &m.failDNS,
		dnsResolversMap: &m.dnsResolvers, dnsFilterMap: &m.dnsFilter, dnsDroppedMap: &m.dnsDropped,
		dnsAccountsMap: &m.dnsAccounts, dnsOtherMap: &m.dnsOther, dnsBigMap: &m.dnsBig, dnsOwnersMap: &m.dnsOwners,
		resolverUIDsMap: &m.resolverUIDs,
		standing4Name:   &m.standing4, standing6Name: &m.standing6,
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
// kernel refuses is PLATFORM_UNSUPPORTED, and nothing is attached. Without
// the marks of the kernel's sockets, or the UDP socket iterator, the sensor
// runs and doctor says what is lost. The programs of the cgroup tree allow
// everything while the fail map says fail-open, the only action this build
// writes, so their end changes nothing on the network.
//
// Without a pin folder the programs end with this process. With one, Run
// loads the maps of pinnedMaps from the pins of its layout, or pins new
// ones, and pins each link in a new generation folder as it attaches it.
// Only once every link of the new generation is attached does it remove
// the older generations and the other layouts: on an upgrade the new
// programs are attached before the old ones are detached. A Run that fails
// before that removes its own generation, so the older one stays attached.
// The links stay attached after Run returns; the next start replaces them.
// The seed adds only the processes the exec map lacks, so an entry the
// exec program wrote while zoyyad was stopped, or before an upgrade, stays
// as the kernel wrote it, even when the process swapped its executable
// since.
func (s *Sensor) Run(ctx context.Context, sink sensor.Sink) error {
	// A Run that ends, however, cannot hold zoyyad's start.
	defer s.arm()
	if p, ok := sink.(sensor.FailPolicy); ok {
		s.mu.Lock()
		s.policy = p
		s.mu.Unlock()
	}
	// A strict mode holds from the start, before anything that can fail:
	// the queue's table goes in before the kernel is probed, the programs
	// load or the first heartbeat, so no failure of the sensor leaves the
	// network open while zoyyad runs.
	s.holdAtStart()
	err := s.run(ctx, sink)
	if err != nil && s.queue != nil && ctx.Err() == nil {
		// The sensor did not load, or stopped early. zoyyad serves on, so
		// the table follows the mode until it stops: every way back opens,
		// and the queue's doctor line fails, so status says degraded.
		s.loadFailed(err)
		s.logf("zoyyad: the sensor does not run: %v; the queue's table follows the mode until zoyyad stops", err)
		s.followAfterFailure(ctx)
	}
	return err
}

// run is Run's work once the policy is set and the start holds.
func (s *Sensor) run(ctx context.Context, sink sensor.Sink) error {
	k := runningKernel{}
	checks, err := startProbe(k, s.cgroup)
	s.addChecks(checks...)
	if err != nil {
		return err
	}
	marksErr := probeMarks(k)
	namesErr := probeNames(k)
	full, err := collectionSpec()
	if errors.Is(err, fs.ErrNotExist) {
		return s.failed(out.Errf(out.PlatformUnsupported, "install a release build of Zoyya",
			"this build of zoyyad has no eBPF objects"))
	}
	if err != nil {
		return s.failed(err)
	}
	// The iterator loads on its own, after the rest: the rest runs where it
	// does not load.
	spec := full.Copy()
	delete(spec.Programs, kernelUDPProgram)
	for _, a := range dnsAttachments {
		delete(spec.Programs, a.name)
	}
	delete(spec.Programs, resolverProgram)
	if marksErr != nil {
		withoutMarks(spec)
	}
	cache := btf.NewCache() // the same types for every load and for the btrfs line
	opts := ebpf.CollectionOptions{Cache: cache}
	gen := ""    // the folder the links of this start are pinned in
	kept := true // false while a failed start must remove gen
	if s.pins != nil {
		if gen, err = s.pins.newGeneration(); err != nil {
			return s.failed(err)
		}
		kept = false
		defer func() {
			if !kept { // this start failed: the older generation stays attached
				_ = os.RemoveAll(gen)
			}
		}()
		pinMaps(spec)
		opts.Maps.PinPath = s.pins.maps()
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		return s.failed(fmt.Errorf("the maps pinned in %s differ from this build's, so its layout number must be raised: %w",
			opts.Maps.PinPath, err))
	}
	if err != nil {
		return s.failed(out.Errf(out.PlatformUnsupported, "run `zoyya doctor` to see what the kernel lacks",
			"the kernel refused the sensor's programs: %v", err))
	}
	defer coll.Close()
	m, err := mapsOf(coll)
	if err != nil {
		return s.failed(err)
	}
	// Before any link of this start attaches: the resolvers of the fail
	// allow list, then the fail state of the mode in force and a fresh
	// heartbeat, in place of whatever a pinned map kept. From here the
	// decision loop keeps them fresh (Beat).
	if err := syncFailDNS(m.failDNS, s.failResolvers()); err != nil {
		return s.failed(err)
	}
	if err := writeBeat(m.fail, s.failState(), false); err != nil {
		return s.failed(err)
	}
	// Also before any link attaches: the standing deny maps of
	// silent-allow, the only mode of this build, which are empty.
	if err := syncStanding(m.standing4, m.standing6, nil); err != nil {
		return s.failed(err)
	}
	var (
		kernelUDP *link.Iter
		iterErr   error
	)
	if marksErr == nil { // without marks no socket may count as the kernel's own
		kernelUDP, iterErr = openIterator(full, m, cache)
	}
	if kernelUDP != nil {
		defer kernelUDP.Close()
	}
	s.addChecks(kernelSocketsCheck(marksErr, iterErr))
	host, err := openProcHost()
	if err != nil {
		return s.failed(err)
	}
	defer host.Close()
	types := btrfsTypes(cache)
	s.mu.Lock()
	s.host, s.rootFS, s.btrfsTypes = host, host.rootOnBtrfs(), types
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

	tps, err := attachTracepoints(coll, gen)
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
	missed, err := seed(host, table, lineage, types)
	if err != nil {
		return s.failed(err)
	}
	// A sweep that fails leaves entries of ended processes, which cost room
	// only; the doctor line of the exec records shows a map that fills, and
	// the next sweep tries again.
	_, _ = sweep(host, table)
	links, err := attach(coll, cg, gen)
	if err != nil {
		return s.failed(err)
	}
	defer closeLinks(links)
	// The DNS programs load and attach on their own: without them the
	// sensor runs, and no connection gets a host name.
	var dnsLinks []link.Link
	if namesErr == nil {
		dnsLinks, namesErr = openDNS(full, m, cache, cg, gen)
	}
	// The DNS programs count the bytes too: without them nothing does.
	counting := namesErr == nil
	defer closeLinks(dnsLinks)
	// The resolver program loads on its own too: without it a name a
	// local resolver gives a program over varlink is a name of others.
	var resolverErr error = errors.New("the DNS programs do not run")
	if namesErr == nil {
		var rl link.Link
		if rl, resolverErr = openResolver(full, m, cache, gen); rl != nil {
			dnsLinks = append(dnsLinks, rl)
		}
	}
	s.addChecks(resolverCheck(resolverErr))
	// Without it, while a local resolver's account exists, names it gave
	// may be missing for any account: every connect reads "name unknown".
	if namesErr == nil && resolverErr != nil && len(resolverUIDs()) > 0 {
		s.mu.Lock()
		s.resolverOff = resolverErr
		s.mu.Unlock()
	}
	if s.pins != nil {
		// Every link of this start is attached and pinned: from here a
		// crash leaves it attached, and the older links go.
		kept = true
		if s.beforeRetire != nil {
			if err := s.beforeRetire(); err != nil {
				return s.failed(err)
			}
		}
		s.addChecks(retireCheck(s.pins.retire(gen)))
	}
	var dnsRd *ringbuf.Reader
	if namesErr == nil {
		if dnsRd, namesErr = ringbuf.NewReader(m.dnsEvents); namesErr == nil {
			defer dnsRd.Close()
		}
	}
	dns := s.openNames(dnsRd, namesErr)
	if dns != nil {
		s.mu.Lock()
		dns.resolverOff = s.resolverOff
		s.mu.Unlock()
		dns.lost = func() (uint64, error) { return perCPUSum(m.dnsLost, 0) }
		dns.over = func() (uint64, error) { return perCPUSum(m.dnsDropped, dnsDropOver) }
		dns.accounts = func() (map[uint32]dnsAccount, dnsAccount, error) { return readDNSAccounts(m.dnsAccounts, m.dnsOther) }
		dns.setKernel = kernelResolvers(m.dnsResolvers, m.dnsFilter)
		dns.setResolvers(dns.tracker.Resolvers())
		// Root and the resolver's account send for everyone: a budget of
		// their own. A write that fails leaves them the common budget.
		for _, uid := range bigDNSAccounts() {
			_ = m.dnsBig.Put(uid, uint8(1))
		}
		// One person's subordinate uids share the budget of the person.
		table := s.accounts
		dns.ranges, dns.setOwners = table.Ranges, writeOwners(m.dnsOwners)
		dns.setRanges(table.Ranges(time.Now()))
	}
	s.mu.Lock()
	s.live = &liveMaps{connLost: m.connLost, procLost: m.procLost, connLostTime: m.connLostTime, sendSkipped: m.sendSkipped,
		execMisses: m.execMisses, execShareUID: m.execShareUID, sockMap: m.sockMap, execMap: m.execMap,
		sockDropped: m.sockDropped, udpReleased: m.udpReleased,
		unmarkedFull: m.unmarkedFull, dnsLost: m.dnsLost, dnsDropped: m.dnsDropped, fail: m.fail, failDNS: m.failDNS, failDNSAt: time.Now(), kernelUDP: kernelUDP, seedMissed: missed}
	s.mu.Unlock()
	defer func() { // before coll.Close closes the maps
		s.mu.Lock()
		s.live = nil
		s.mu.Unlock()
	}()
	sweepCtx, stopSweep := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { sweepUntil(sweepCtx, sweepEvery, host, table) })
	own := newSockOwners(sockBytesSize)
	var silent *silentWatch
	if ts, ok := sink.(sensor.TrafficSink); ok && counting {
		if _, ok := sink.(sensor.SilentSink); ok {
			silent = newSilentWatch()
		}
		wg.Go(func() { s.countUntil(sweepCtx, m.sockBytes, own, silent, ts) })
	}
	defer func() { // before the host and the maps close
		stopSweep()
		wg.Wait()
	}()
	s.addChecks(programsCheck(s.cgroup, s.pins))
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()
	recs := &records{host: host, lineage: lineage, sink: sink, procLost: func() (uint64, error) { return perCPUSum(m.procLost, 0) },
		dns: dns, sends: s.sends, owners: own, silent: silent}
	if s.queue == nil {
		s.arm() // the fail map, the standing deny maps and every link are in place
		return s.read(rd, recs)
	}
	// The queue runs while the reader does: it reads the sock map and the
	// sends the reader keeps. It stops first, so its table is gone before
	// the programs and the maps close. A queue that cannot run leaves the
	// sensor running; its doctor line says why.
	qctx, stopQueue := context.WithCancel(ctx)
	var qwg sync.WaitGroup
	qo := *s.queue
	if d, ok := sink.(sensor.Decider); ok && qo.decider == nil {
		qo.decider = d
	}
	if l, ok := sink.(sensor.DropLogger); ok && qo.drops == nil {
		qo.drops = l
	}
	// Armed once the queue's table is in place too, or the queue ended
	// without it; its doctor line then says why.
	qwg.Go(func() {
		s.superviseQueue(qctx, qo, func(ctx context.Context, o queueOptions) error {
			return runQueue(ctx, s, o, &s.queueStats)
		})
		s.arm()
	})
	defer qwg.Wait()
	defer stopQueue()
	return s.read(rd, recs)
}

// Armed is closed once the fail state is in force in the kernel: the fail
// map holds the fail action of the mode in force and a fresh heartbeat, the
// standing deny maps are written, every program is attached, and the
// queue's table is in place when the sensor runs the queue. It is also
// closed once Run has ended without that (sensor.Armer).
func (s *Sensor) Armed() <-chan struct{} { return s.armed }

func (s *Sensor) arm() { s.armOnce.Do(func() { close(s.armed) }) }

// failState is the fail state of the mode in force, as the sink of Run
// tells it; the open one before Run, or with a sink that does not tell.
func (s *Sensor) failState() sensor.FailState {
	s.mu.Lock()
	p := s.policy
	s.mu.Unlock()
	if p == nil {
		return sensor.FailState{}
	}
	return p.FailState()
}

// openNames makes the tracker of host names, reading DNS records from rd:
// for the network namespace and the resolvers of the options, or for the
// host's and the machine's configured ones. When off says why the DNS
// programs do not run, or the host network namespace is not known, the
// sensor runs on, no connection gets a name, and the reader is nil.
func (s *Sensor) openNames(rd *ringbuf.Reader, off error) *dnsReader {
	host := s.netns
	if off == nil && host == 0 {
		host, off = hostNetns()
	}
	t := names.NewTracker(host)
	if off != nil {
		s.mu.Lock()
		s.names, s.namesOff = t, off
		s.mu.Unlock()
		return nil
	}
	d := &dnsReader{rd: rd, tracker: t}
	if s.resolvers != nil {
		t.SetResolvers(s.resolvers)
	} else {
		d.resolvers = func() []netip.Addr { return readResolvers(resolverFiles) }
	}
	_ = d.drain(time.Now()) // reads the resolvers; the ring is empty yet
	s.mu.Lock()
	s.names = t
	s.mu.Unlock()
	return d
}

// dnsMaps are the maps of the running collection the DNS programs share:
// without one of them, LoadAndAssign would make the programs a private,
// empty copy of it. The egress program reads the standing deny maps.
func dnsMaps(m objectMaps) map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		sockMapName: m.sockMap, sockBytesName: m.sockBytes, dnsEventsMap: m.dnsEvents, dnsLostMap: m.dnsLost,
		dnsResolversMap: m.dnsResolvers, dnsFilterMap: m.dnsFilter, dnsDroppedMap: m.dnsDropped,
		dnsAccountsMap: m.dnsAccounts, dnsOtherMap: m.dnsOther, dnsBigMap: m.dnsBig, dnsOwnersMap: m.dnsOwners,
		standing4Name: m.standing4, standing6Name: m.standing6,
	}
}

// openDNS loads the DNS programs of spec with the maps of the running
// collection, and attaches them to cg as cgroup links, each pinned in pin
// unless pin is "". On an error nothing of them stays attached. The
// programs can be closed once the links hold them.
func openDNS(spec *ebpf.CollectionSpec, m objectMaps, cache *btf.Cache, cg *os.File, pin string) (links []link.Link, err error) {
	var objs struct {
		Out *ebpf.Program `ebpf:"zoyya_dns_out"`
		In  *ebpf.Program `ebpf:"zoyya_dns_in"`
	}
	if err := spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{Cache: cache, MapReplacements: dnsMaps(m)}); err != nil {
		return nil, fmt.Errorf("the kernel refused the DNS programs: %w", err)
	}
	defer objs.Out.Close()
	defer objs.In.Close()
	defer func() {
		if err != nil {
			dropLinks(links)
			links = nil
		}
	}()
	for _, a := range dnsAttachments {
		p := objs.Out
		if a.name == "zoyya_dns_in" {
			p = objs.In
		}
		l, aerr := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: p, Attach: a.attach})
		if aerr != nil {
			return links, fmt.Errorf("attaching %s to %s: %w", a.name, cg.Name(), aerr)
		}
		links = append(links, l)
		if err := pinLink(l, pin, a.name); err != nil {
			return links, err
		}
	}
	return links, nil
}

// openResolver loads the resolver program of spec with the maps of the
// running collection, gives it the accounts of the local resolvers, and
// attaches it to its kernel function, pinned in pin unless pin is "".
func openResolver(spec *ebpf.CollectionSpec, m objectMaps, cache *btf.Cache, pin string) (l link.Link, err error) {
	for _, uid := range resolverUIDs() {
		if err := m.resolverUIDs.Put(uid, uint8(1)); err != nil {
			return nil, fmt.Errorf("giving the resolver program the account %d: %w", uid, err)
		}
	}
	var objs struct {
		Prog *ebpf.Program `ebpf:"zoyya_resolver"`
	}
	if err := spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{Cache: cache, MapReplacements: resolverMaps(m)}); err != nil {
		return nil, fmt.Errorf("the kernel refused the resolver program: %w", err)
	}
	defer objs.Prog.Close()
	l, err = link.AttachTracing(link.TracingOptions{Program: objs.Prog})
	if err != nil {
		return nil, fmt.Errorf("attaching %s to %s: %w", resolverProgram, resolverHook, err)
	}
	if err := pinLink(l, pin, resolverProgram); err != nil {
		dropLinks([]link.Link{l})
		return nil, err
	}
	return l, nil
}

// resolverMaps are the maps of the running collection the resolver
// program shares with the DNS programs.
func resolverMaps(m objectMaps) map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		dnsEventsMap: m.dnsEvents, dnsLostMap: m.dnsLost, dnsDroppedMap: m.dnsDropped,
		dnsAccountsMap: m.dnsAccounts, dnsOtherMap: m.dnsOther, dnsBigMap: m.dnsBig, dnsOwnersMap: m.dnsOwners,
		resolverUIDsMap: m.resolverUIDs,
	}
}

// openIterator loads the UDP socket iterator of spec with the maps of the
// running collection, and attaches it. The program can be closed once the
// link holds it.
func openIterator(spec *ebpf.CollectionSpec, m objectMaps, cache *btf.Cache) (*link.Iter, error) {
	var objs struct {
		Prog *ebpf.Program `ebpf:"zoyya_kernel_udp"`
	}
	err := spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{Cache: cache,
		MapReplacements: map[string]*ebpf.Map{kernelMarksName: m.kernelMarks, unmarkedName: m.unmarked}})
	if err != nil {
		return nil, err
	}
	defer objs.Prog.Close()
	return link.AttachIter(link.IterOptions{Program: objs.Prog})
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

// countUntil reads the byte counts every sensor.TrafficEvery, and once more
// when ctx ends, and gives them to sink. A read that fails is written to
// the log and tried again at the next tick: its bytes stay in the map.
func (s *Sensor) countUntil(ctx context.Context, m *ebpf.Map, own *sockOwners, silent *silentWatch, sink sensor.TrafficSink) {
	tick := time.NewTicker(sensor.TrafficEvery)
	defer tick.Stop()
	var d byteDeltas
	read := func() {
		if err := s.readTraffic(m, &d, own, silent, sink); err != nil {
			s.logf("zoyyad: reading the byte counts: %v", err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			read()
			return
		case <-tick.C:
			read()
		}
	}
}

// readTraffic reads the bytes map, gives sink what each socket sent and
// received since the last read, with its owner, and removes the entries
// that did not grow. A removed entry that is still in use is made again
// by its next packet, and counts from zero. With silent, it first looks up
// which watched sockets are gone, then gives sink the ones the counts
// prove sent nothing (sensor.SilentSink).
func (s *Sensor) readTraffic(m *ebpf.Map, d *byteDeltas, own *sockOwners, silent *silentWatch, sink sensor.TrafficSink) error {
	var (
		closed   map[uint64]bool
		drops    uint64
		dropsErr error
	)
	if silent != nil {
		closed = make(map[uint64]bool)
		for _, c := range silent.cookies() {
			if s.released(c) {
				closed[c] = true
			}
		}
		// After the lookups: a drop counted by then taints the sockets.
		drops, dropsErr = s.sockDrops()
	}
	counts := make(map[uint64]byteCount)
	var (
		k uint64
		v byteCount
	)
	it := m.Iterate()
	for len(counts) < sockBytesSize && it.Next(&k, &v) {
		counts[k] = v
	}
	if err := it.Err(); err != nil {
		return err
	}
	if silent != nil && dropsErr == nil {
		if quiet := silent.settle(drops, closed, counts, len(counts) >= sockBytesFull, time.Now()); len(quiet) > 0 {
			if ss, ok := sink.(sensor.SilentSink); ok {
				ss.Silent(quiet)
			}
		}
	}
	deltas, idle := d.step(counts)
	for _, c := range idle {
		if err := m.Delete(c); err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
			d.forget(c)
		}
	}
	if len(deltas) == 0 {
		return nil
	}
	find := func(cookie uint64) (owner, bool) {
		sock, ok, err := s.Socket(cookie)
		if err != nil || !ok || !sock.Connected {
			return owner{}, false
		}
		return owner{program: sock.Last.Program, comm: sock.Last.Comm, uid: sock.Last.UID}, true
	}
	sink.Traffic(traffic(deltas, own, find, sensor.Traffic{At: time.Now()}))
	return nil
}

// attach attaches each program of attachments to cgroup as a bpf_link,
// pinned in pin unless pin is "": an unpinned link ends with this process.
// Unlike link.AttachCgroup, link.AttachRawLink never falls back to the old
// attach, whose programs outlive zoyyad and cannot be pinned. On an error
// nothing stays attached.
func attach(coll *ebpf.Collection, cg *os.File, pin string) (links []link.Link, err error) {
	defer func() {
		if err != nil {
			dropLinks(links)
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
		if err := pinLink(l, pin, a.name); err != nil {
			return links, err
		}
	}
	return links, nil
}

// attachTracepoints attaches each process program to its raw tracepoint,
// pinned in pin unless pin is "": an unpinned attachment ends with this
// process. On an error nothing stays attached.
func attachTracepoints(coll *ebpf.Collection, pin string) (links []link.Link, err error) {
	defer func() {
		if err != nil {
			dropLinks(links)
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
		if err := pinLink(l, pin, tp.name); err != nil {
			return links, err
		}
	}
	return links, nil
}

// pinLink pins l as name in the folder pin; "" pins nothing.
func pinLink(l link.Link, pin, name string) error {
	if pin == "" {
		return nil
	}
	if err := l.Pin(filepath.Join(pin, name)); err != nil {
		return fmt.Errorf("pinning the link of %s in %s: %w", name, pin, err)
	}
	return nil
}

// dropLinks detaches links: it removes their pins, then closes them.
func dropLinks(links []link.Link) {
	for _, l := range links {
		_ = l.Unpin() // the folder of a failed start is removed as a whole after this
	}
	closeLinks(links)
}

// closeLinks closes links. A pinned link stays attached: its pin holds it.
func closeLinks(links []link.Link) {
	for _, l := range links {
		_ = l.Close() // fail-open, the programs only allow and record: a link that fails to close changes nothing on the network
	}
}

// read hands each record of the ring to recs until the reader is closed.
// When no record comes for dnsIdle, it reads the DNS ring. The object and
// this decoder ship together, so a record it cannot read is a fault of the
// build and ends the sensor.
func (s *Sensor) read(rd *ringbuf.Reader, recs *records) error {
	var rec ringbuf.Record
	for {
		rd.SetDeadline(time.Now().Add(dnsIdle))
		if err := rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if recs.dns != nil {
					if err := recs.dns.drain(time.Now()); err != nil {
						return s.failed(err)
					}
				}
				continue
			}
			return s.failed(fmt.Errorf("reading the ring: %w", err))
		}
		if err := recs.handle(rec.RawSample, time.Now()); err != nil {
			return s.failed(err)
		}
	}
}

// released tells that the sock_release program saw the UDP socket with
// cookie released, and takes the cookie out of the map. A missing cookie,
// a failed lookup or a sensor that does not run proves nothing: false.
func (s *Sensor) released(cookie uint64) bool {
	var v uint8
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil || s.live.udpReleased.Lookup(cookie, &v) != nil {
		return false
	}
	_ = s.live.udpReleased.Delete(cookie) // a cookie left behind is dropped by the LRU
	return true
}

// sockDrops is the count of sock map drops since the programs were loaded.
func (s *Sensor) sockDrops() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		return 0, errNotRunning
	}
	return perCPUSum(s.live.sockDropped, 0)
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

// errNoIterator: the kernel's UDP socket iterator is not loaded; doctor's
// line of the kernel sockets says why.
var errNoIterator = errors.New("the kernel's UDP socket iterator is not loaded")

// kernelSocketsMax bounds the output of one run of the iterator: 16 bytes
// a socket, so a million sockets.
const kernelSocketsMax = 16 << 20

// KernelSockets runs the UDP socket iterator over the network namespace of
// the calling thread (the kernel takes the namespace of the process that
// opens the iterator), and returns the UDP sockets of the kernel no hook
// saw. A caller that wants another namespace runs it on a locked thread
// that joined that namespace.
func (s *Sensor) KernelSockets() (sensor.KernelSockets, error) {
	raw, full, err := s.kernelUDP()
	if err != nil {
		return sensor.KernelSockets{}, err
	}
	return kernelSockets(raw, full)
}

// kernelUDP runs the iterator once and returns what it wrote, and whether
// the unmarked hash was full. The flag is read after the walk: a socket
// that a hook saw during the walk and could not mark or list sets it.
func (s *Sensor) kernelUDP() (raw []byte, full bool, err error) {
	s.mu.Lock()
	m := s.live
	if m == nil {
		s.mu.Unlock()
		return nil, false, errNotRunning
	}
	if m.kernelUDP == nil {
		s.mu.Unlock()
		return nil, false, errNoIterator
	}
	// Under the lock: Run closes the link only after it took it away from
	// here. The open run holds the program on its own.
	rc, err := m.kernelUDP.Open()
	s.mu.Unlock()
	if err != nil {
		return nil, false, fmt.Errorf("running the UDP socket iterator: %w", err)
	}
	defer rc.Close()
	raw, err = io.ReadAll(io.LimitReader(rc, kernelSocketsMax+1))
	if err != nil {
		return nil, false, fmt.Errorf("reading the UDP socket iterator: %w", err)
	}
	if len(raw) > kernelSocketsMax {
		return nil, false, fmt.Errorf("the UDP socket iterator wrote more than %d bytes", kernelSocketsMax)
	}
	var isFull uint32
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live != m { // Run stopped meanwhile, and may have closed the map
		return nil, false, errNotRunning
	}
	if err := m.unmarkedFull.Lookup(uint32(0), &isFull); err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", unmarkedFullName, err)
	}
	return raw, isFull != 0, nil
}

// LastLoss is when a connect or send record was last lost, or a send left
// off a ring over half full: in ns since boot, the clock of CLOCK_BOOTTIME
// and of the records' times; 0 when none was since the programs were
// loaded.
func (s *Sensor) LastLoss() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		return 0, errNotRunning
	}
	return perCPUMax(s.live.connLostTime, 0)
}
