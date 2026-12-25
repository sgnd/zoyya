package linux

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/account"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/service"
)

// The queue (design, step 7). Each packet is joined to its socket and
// program, then decided by the rules (verdictOf): a flow a rule holds back
// is dropped, every other one accepted.
const (
	queueNum     = 2817 // the nfqueue number of the table's queue rule
	queueLen     = 4096 // packets the kernel holds for zoyyad; more pass (fail-open)
	queueCopy    = 256  // bytes of each packet copied to zoyyad: the headers
	queueWorkers = 4
	// diagTimeout bounds one sock_diag answer; a join past it is unknown.
	diagTimeout = 100 * time.Millisecond
	// verdictTimeout bounds one verdict's write.
	verdictTimeout = time.Second
	// drainIdle and drainMax: on a stop, once the table is gone, zoyyad
	// answers the packets still coming until none came for drainIdle, or
	// for drainMax at most. A packet the kernel holds after that is
	// dropped as the queue closes, and TCP sends its SYN again.
	drainIdle = 100 * time.Millisecond
	drainMax  = time.Second
)

// queueOptions set up a queue.
type queueOptions struct {
	// netns is a file descriptor of the network namespace whose output the
	// queue takes; 0 is zoyyad's own (the host's).
	netns int
	// own is the cgroup v2 path, below the cgroup root, whose sockets skip
	// the queue; "" is zoyyad's own cgroup.
	own string
	num uint16
	// joined, when set, gets each join and its time from queue to verdict.
	joined func(flow, joinResult, time.Duration)
	// decider decides each flow; nil: every flow passes.
	decider sensor.Decider
	// drops logs each flow the queue drops; nil: none is logged.
	drops sensor.DropLogger
	// ready, when set, is called once the table sends flows to the queue.
	ready func()
}

type queue struct {
	o     queueOptions
	s     *Sensor
	nf    *nfqueue.Nfqueue
	stats *queueStats
	snaps *snapshots

	jobs     *lanes
	floods   floods // the flows dropped as they came, summed for the log
	inflight atomic.Int64
	lastPkt  atomic.Int64 // unix ns of the last packet taken
}

// runQueue listens on the queue, then adds the nft table, and sends the
// verdict of each packet until ctx ends. Then it removes the table first, answers
// what is still queued, and closes. Any error before the table is added
// leaves no table; the stats say why the queue does not run.
func runQueue(ctx context.Context, s *Sensor, o queueOptions, stats *queueStats) (err error) {
	defer func() {
		if err == nil {
			stats.stop(errQueueStopped)
			return
		}
		stats.stop(err)
	}()
	if o.num == 0 {
		o.num = queueNum
	}
	level, id, err := ownCgroup(o.own)
	if err != nil {
		return err
	}
	q := &queue{o: o, s: s, stats: stats, jobs: newLanes()}
	q.snaps = &snapshots{run: q.kernelRun}
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: o.num, NetNS: o.netns, MaxQueueLen: queueLen,
		MaxPacketLen: queueCopy, Copymode: nfqueue.NfQnlCopyPacket, Flags: nfqueue.NfQaCfgFlagFailOpen | nfqueue.NfQaCfgFlagUIDGid,
		WriteTimeout: verdictTimeout})
	if err != nil {
		return fmt.Errorf("opening the queue: %w", err)
	}
	q.nf = nf
	defer nf.Close()

	var workers sync.WaitGroup
	srcs := make([]*liveSource, 0, queueWorkers)
	for range queueWorkers {
		c, err := dialDiag(o.netns)
		if err != nil {
			for _, src := range srcs {
				src.close()
			}
			return err
		}
		srcs = append(srcs, &liveSource{diag: c, s: s, q: q})
	}
	warmDiag(srcs[0].diag)
	for _, src := range srcs {
		workers.Go(func() {
			defer src.close() // the worker owns its source: it may dial again
			for {
				j, ok := q.jobs.pop()
				if !ok {
					return
				}
				q.decide(src, j)
			}
		})
	}
	defer func() {
		q.jobs.close()
		// Bounded as the drain is: a stuck worker does not hold the stop.
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(drainMax):
		}
	}()

	runCtx, fatal := context.WithCancelCause(ctx)
	defer fatal(nil)
	// The summaries of the flows dropped as they came go to the log each
	// floodInterval, and once more after the stop, so none is lost.
	var flusher sync.WaitGroup
	flusher.Go(func() {
		t := time.NewTicker(floodInterval)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				q.floods.flush(o.drops)
			}
		}
	})
	defer func() {
		flusher.Wait()
		q.floods.flush(o.drops)
	}()
	regCtx, unregister := context.WithCancel(context.Background())
	defer unregister()
	err = nf.RegisterWithErrorFunc(regCtx, q.take, func(err error) int {
		if regCtx.Err() != nil {
			return 1
		}
		var op *netlink.OpError
		if errors.As(err, &op) && op.Timeout() {
			return 0
		}
		if errors.Is(err, unix.ENOBUFS) { // the kernel passed what it could not send (fail-open)
			stats.count(&stats.lost)
			return 0
		}
		fatal(fmt.Errorf("reading the queue: %w", err))
		return 1
	})
	if err != nil {
		return fmt.Errorf("listening on the queue: %w", err)
	}
	if err := addQueueTable(o.netns, o.num, level, id); err != nil {
		return err
	}
	stats.stop(nil)
	if o.ready != nil {
		o.ready()
	}
	<-runCtx.Done()
	// The stop: no new packet is queued once the table is gone; then the
	// ones still coming are answered, the workers drain, and only then the
	// queue closes (which drops what the kernel still holds).
	_, rmErr := service.RemoveQueueTable(o.netns)
	q.drain()
	q.jobs.close()
	// A worker that never finishes cannot hold the stop: after drainMax
	// the queue closes, and the kernel drops what it still holds.
	for end := time.Now().Add(drainMax); q.inflight.Load() > 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if cause := context.Cause(runCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		return errors.Join(cause, rmErr)
	}
	return rmErr
}

// dialDiag opens a sock_diag socket in the network namespace netns (0:
// this process's own).
func dialDiag(netns int) (*netlink.Conn, error) {
	c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, &netlink.Config{NetNS: netns})
	if err != nil {
		return nil, fmt.Errorf("opening sock_diag: %w", err)
	}
	return c, nil
}

// warmTimeout bounds the first sock_diag requests of a queue.
const warmTimeout = 5 * time.Second

// warmDiag asks c once for TCP and once for UDP sockets, with no socket to
// find, so the kernel loads the sock_diag modules of both before the first
// join: loading one can take longer than diagTimeout, and a join past it is
// unknown. A failure here is a failure of the joins later, so it is not
// kept.
func warmDiag(c *netlink.Conn) {
	for _, p := range []uint8{protoTCP, protoUDP} {
		if err := c.SetDeadline(time.Now().Add(warmTimeout)); err != nil {
			return
		}
		_, _ = c.Execute(netlink.Message{
			Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request | netlink.Dump},
			Data:   append(diagRequest(afInetDiag, p, nil), portFilter(0)...),
		})
	}
}

// ownCgroup is the level and id of the cgroup whose sockets skip the queue.
func ownCgroup(own string) (uint32, uint64, error) {
	var (
		p     string
		level uint32
		err   error
	)
	if own == "" {
		b, rerr := os.ReadFile("/proc/self/cgroup")
		if rerr != nil {
			return 0, 0, rerr
		}
		p, level, err = ownCgroupPath(b)
	} else {
		p, level, err = cgroupLevel(own)
	}
	if err != nil {
		return 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(rootCgroup, p), &st); err != nil {
		return 0, 0, fmt.Errorf("reading the cgroup %s: %w", p, err)
	}
	return level, st.Ino, nil
}

// take is the queue's callback: it hands the packet to its account's lane
// (laneOf).
// A packet of an account that holds its share is dropped; with the whole
// backlog full, or while stopping, the packet gets the fail action of the
// mode at once (undecided). It never blocks the reader.
func (q *queue) take(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}
	j := job{id: *a.PacketID, taken: bootNS(), at: time.Now(), acct: noUID}
	if a.UID != nil {
		j.acct = laneOf(q.accounts(), *a.UID, j.at)
	}
	if a.Payload != nil {
		j.payload = slices.Clone(*a.Payload)
	}
	q.lastPkt.Store(j.at.UnixNano())
	q.inflight.Add(1)
	r := q.jobs.push(j)
	switch r {
	case pushed:
		return 0
	case overShare:
		q.stats.count(&q.stats.overShare)
	case fullLanes:
		q.stats.count(&q.stats.busy)
	}
	f := sensor.FailState{}
	if q.s != nil {
		f = q.s.failState()
	}
	v := overflowVerdict(r, f)
	q.verdict(j.id, v)
	if v == sensor.Drop {
		q.floods.add(a.UID, overflowCause(r), j.at)
	}
	q.inflight.Add(-1)
	return 0
}

// drain waits until no packet came for drainIdle, or drainMax passed.
func (q *queue) drain() {
	end := time.Now().Add(drainMax)
	for time.Now().Before(end) {
		if q.inflight.Load() == 0 && time.Since(time.Unix(0, q.lastPkt.Load())) >= drainIdle {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// decide joins one packet, decides it, and sends its verdict. The verdict
// is sent in a defer, so a join or a decision that fails, or panics, still
// answers: the fail action of the mode in force, as for any flow nothing
// decided.
func (q *queue) decide(src joinSource, j job) {
	res := joinResult{Why: joinNoPacket}
	var f flow
	undec := q.undecided()
	v, late := undec, false
	var (
		ev      sensor.Event
		dec     sensor.Decision
		decided bool
	)
	defer func() {
		if recover() != nil {
			res, v, decided = joinResult{Why: joinFailed}, undec, false
		}
		q.verdict(j.id, v)
		q.logDrop(v, ev, dec, decided)
		took := time.Since(j.at)
		q.inflight.Add(-1)
		q.stats.decided(res, v, took, late)
		if q.o.joined != nil {
			q.o.joined(f, res, took)
		}
	}()
	var err error
	if f, err = parseFlow(j.payload); err == nil {
		res = joinFlow(src, f, j.taken)
		joined := time.Since(j.at)
		late = joined > decisionDeadline
		if late && lateDrops(j) { // late because its own account floods
			v, ev = sensor.Drop, eventOf(f, res)
		} else {
			dec, ev, decided = verdictOf(q.o.decider, f, res, joined, undec)
			v = dec.Verdict
		}
	}
}

// logDrop hands a dropped flow to the drop logger, with the event its
// verdict was made on and, when the decider made it, its decision; a flow
// that passed, or one whose headers could not be read, is not logged here.
func (q *queue) logDrop(v sensor.Verdict, ev sensor.Event, dec sensor.Decision, decided bool) {
	if v != sensor.Drop || q.o.drops == nil || !ev.IP.IsValid() {
		return
	}
	cause := sensor.DropFail
	if decided {
		cause = sensor.DropDecided
	}
	q.o.drops.Dropped(ev, dec, cause)
}

// accounts is the table that names the person of a uid; nil with no
// sensor, as in a test.
func (q *queue) accounts() *account.Table {
	if q.s == nil {
		return nil
	}
	return q.s.accounts
}

// undecided is the verdict on a flow nothing decided: the fail action of
// the mode in force (no sensor, as in a test: accept).
func (q *queue) undecided() sensor.Verdict {
	if q.s == nil {
		return sensor.Accept
	}
	return undecided(q.s.failState())
}

// verdict sends v for id, and once more if the first write fails. A drop
// that the kernel never takes leaves the packet held until the queue
// closes or the kernel's queue is full, which then passes it (fail-open).
func (q *queue) verdict(id uint32, v sensor.Verdict) {
	nv := nfqueue.NfAccept
	if v == sensor.Drop {
		nv = nfqueue.NfDrop
	}
	q.stats.count(&q.stats.verdicts)
	if q.nf.SetVerdict(id, nv) == nil {
		return
	}
	if q.nf.SetVerdict(id, nv) != nil {
		q.stats.count(&q.stats.refused)
	}
}

// kernelRun is one run of the UDP socket iterator in the queue's network
// namespace, and the time of the last lost record read after it.
func (q *queue) kernelRun() snapshot {
	var snap snapshot
	err := inNetns(q.o.netns, func() error {
		snap.Sockets, snap.Err = q.s.KernelSockets()
		return nil
	})
	if err != nil {
		return snapshot{Err: err}
	}
	if snap.Err == nil {
		snap.LastLoss, snap.Err = q.s.LastLoss()
	}
	return snap
}

// inNetns runs f on a locked thread in the network namespace netns (0: the
// thread's own). A thread that cannot go back is left locked, so the
// runtime ends it rather than reuse it.
func inNetns(netns int, f func() error) error {
	if netns == 0 {
		return f()
	}
	runtime.LockOSThread()
	self, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer self.Close()
	if err := unix.Setns(netns, unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	ferr := f()
	if err := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); err != nil {
		return errors.Join(ferr, err)
	}
	runtime.UnlockOSThread()
	return ferr
}

// liveSource is the join's view of the kernel for one worker: its own
// sock_diag socket, and the sensor's maps. Only its worker uses it.
type liveSource struct {
	diag *netlink.Conn // nil after a failed request, until the next one dials
	s    *Sensor
	q    *queue
}

// execute sends m on the source's sock_diag socket and reads its answer
// within diagTimeout. A request that failed, other than with ENOENT (no
// such socket), may leave its answer on the socket, which the next request
// would read as its own: the netlink library then fails it with a
// mismatched sequence, and every request after it, so the socket is closed
// and the next request dials a new one.
func (l *liveSource) execute(m netlink.Message) ([]netlink.Message, error) {
	if l.diag == nil {
		c, err := dialDiag(l.q.o.netns)
		if err != nil {
			return nil, err
		}
		l.diag = c
	}
	msgs, err := l.exchange(m)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		l.close()
	}
	return msgs, err
}

func (l *liveSource) exchange(m netlink.Message) ([]netlink.Message, error) {
	if err := l.diag.SetDeadline(time.Now().Add(diagTimeout)); err != nil {
		return nil, err
	}
	return l.diag.Execute(m)
}

// close closes the source's sock_diag socket.
func (l *liveSource) close() {
	if l.diag != nil {
		_ = l.diag.Close()
		l.diag = nil
	}
}

// lookupTCP asks for the TCP socket with both ends of f. An IPv4 flow may
// come from an IPv6 socket with IPv4-mapped addresses, so it is asked for
// in both families.
func (l *liveSource) lookupTCP(f flow) (diagSock, bool, error) {
	if !f.Src.Addr().Is4() {
		return l.lookupTCPIn(afInet6Diag, f)
	}
	s, ok, err := l.lookupTCPIn(afInetDiag, f)
	if err == nil && !ok {
		return l.lookupTCPIn(afInet6Diag, mapped(f))
	}
	return s, ok, err
}

// mapped is f with its IPv4 addresses written as IPv4-mapped IPv6.
func mapped(f flow) flow {
	m := func(a netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr().As16()), a.Port())
	}
	return flow{Src: m(f.Src), Dst: m(f.Dst), Proto: f.Proto}
}

func (l *liveSource) lookupTCPIn(family uint8, f flow) (diagSock, bool, error) {
	msgs, err := l.execute(netlink.Message{
		Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request},
		Data:   diagRequest(family, protoTCP, &f),
	})
	if errors.Is(err, unix.ENOENT) {
		return diagSock{}, false, nil
	}
	if err != nil {
		return diagSock{}, false, err
	}
	for _, m := range msgs {
		if m.Header.Type == sockDiagByFamily {
			s, err := parseDiagMsg(m.Data)
			return s, err == nil, err
		}
	}
	return diagSock{}, false, nil
}

func (l *liveSource) dumpUDP(f flow) ([]diagSock, error) {
	families := []uint8{afInet6Diag}
	if f.Src.Addr().Unmap().Is4() {
		families = []uint8{afInetDiag, afInet6Diag}
	}
	var out []diagSock
	for _, fam := range families {
		msgs, err := l.execute(netlink.Message{
			Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request | netlink.Dump},
			Data:   append(diagRequest(fam, protoUDP, nil), portFilter(f.Src.Port())...),
		})
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Type != sockDiagByFamily {
				continue
			}
			s, err := parseDiagMsg(m.Data)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
	return out, nil
}

func (l *liveSource) socket(cookie uint64) (sensor.Socket, bool, error) { return l.s.Socket(cookie) }

func (l *liveSource) sentSince(cookie uint64, dst netip.AddrPort, proto uint8, t uint64, wait time.Duration) (sensor.Event, bool) {
	return l.s.sends.since(cookie, dst, proto, t, wait)
}

func (l *liveSource) kernelAfter(t uint64) snapshot { return l.q.snaps.after(t, bootNS) }

func (l *liveSource) connectSince(cookie uint64, dst netip.AddrPort, proto uint8, proc sensor.ProcessKey, t uint64, wait time.Duration) (sensor.Event, bool) {
	return l.s.sends.connectSince(cookie, dst, proto, proc, t, wait)
}
