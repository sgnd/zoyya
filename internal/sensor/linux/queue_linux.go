package linux

import (
	"context"
	"encoding/binary"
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
	queueLen     = 4096 // packets the kernel holds for zoyyad; more get the fail action (passesWhenFull)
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
	// down, when set, is called when the queue ends by an error, before its
	// table goes (superviseQueue).
	down func()
	// restarts is how often superviseQueue starts a queue that ended again:
	// 0 is queueRestarts, below 0 never (a test's).
	restarts int
	// enabled, when set, tells whether the unit is enabled (a test's);
	// nil: unitEnabled.
	enabled func() bool
	// noLabels and noConntrack, when set, act as a kernel without
	// conntrack labels, or without conntrack for the queue (a test's).
	noLabels, noConntrack bool
	// inject, when set, ends the queue with the error it gives (a test's
	// reader error).
	inject <-chan error
	// length is the packets the kernel holds; 0: queueLen (a test's).
	length uint32
}

type queue struct {
	o     queueOptions
	s     *Sensor
	nf    *nfqueue.Nfqueue
	stats *queueStats
	snaps *snapshots

	jobs     *lanes
	units    *unitLanes // the lanes of root's units; the reader's alone
	floods   floods     // the flows dropped as they came, summed for the log
	procs    procLimit  // the drops of each process in the window
	inflight atomic.Int64
	resend   atomic.Bool // the kernel refused the full queue's switch: send it again
	// switchSent is when the last switch of the full queue's action went
	// out (unix ns), 0 once answered: only then is a refusal errno the
	// kernel's answer to it.
	switchSent atomic.Int64
	lastPkt    atomic.Int64 // unix ns of the last packet taken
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
	q := &queue{o: o, s: s, stats: stats, jobs: newLanes(), units: newUnitLanes(cgroupPath)}
	q.snaps = &snapshots{run: q.kernelRun}
	full := sensor.FailState{}
	if s != nil {
		full = s.failState()
	}
	if o.length == 0 {
		o.length = queueLen
	}
	// Root's lanes by unit need the conntrack with each packet and the
	// conntrack labels. A kernel that cannot give either does not stop the
	// queue: it runs as v0.4.0 did, with one lane for root (sharedLane).
	ct := q.probeConntrack()
	flags := queueFlags(full)
	if ct {
		flags |= nfqueue.NfQaCfgFlagConntrack
	}
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: o.num, NetNS: o.netns, MaxQueueLen: o.length,
		MaxPacketLen: queueCopy, Copymode: nfqueue.NfQnlCopyPacket, Flags: flags,
		WriteTimeout: verdictTimeout})
	if err != nil {
		return fmt.Errorf("opening the queue: %w", err)
	}
	q.nf = nf
	defer nf.Close()
	stats.opened()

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
		return q.readError(err, fatal)
	})
	if err != nil {
		return fmt.Errorf("listening on the queue: %w", err)
	}
	ts := tableFor(full, nil)
	if s != nil {
		ts = tableFor(full, s.failResolvers())
	}
	ts.labels = ct
	if ts.labels {
		var lerr error
		if o.noLabels {
			lerr = unix.EOPNOTSUPP // as a kernel without labels answers
		} else {
			lerr = addQueueTable(o.netns, o.num, level, id, ts)
		}
		if lerr != nil {
			ts.labels = false
			q.sharedLane("CONFIG_NF_CONNTRACK_LABELS", fmt.Errorf("adding the table with the label rule: %w", lerr))
		}
	}
	if !ts.labels {
		// An error here is not about the labels: the table has none.
		if err := addQueueTable(o.netns, o.num, level, id, ts); err != nil {
			return err
		}
	}
	labels := ts.labels
	if s != nil {
		watchCtx, endWatch := context.WithCancel(runCtx)
		watched := make(chan struct{})
		now := make(chan closeRequest)
		s.closeNow.Store(&now)
		go func() {
			defer close(watched)
			defer s.closeNow.CompareAndSwap(&now, nil)
			current := func() (sensor.FailState, string) {
				f := s.failState()
				return f, tableFor(f, s.failResolvers()).key()
			}
			followMode(watchCtx, fullActionEvery, ts.key(), current,
				func(f sensor.FailState) error {
					q.switchSent.Store(time.Now().UnixNano())
					err := setFullAction(nf, o.num, f)
					stats.switched(!passesWhenFull(f), err)
					if err != nil {
						return err
					}
					next := tableFor(f, s.failResolvers())
					next.labels = labels
					return addQueueTable(o.netns, o.num, level, id, next)
				},
				func(err error) {
					stats.count(&stats.switchFailed)
					s.logf("zoyyad: queue: %v; fail state %s; tried again", err, failName(s.failState()))
				}, func() bool { return q.resend.Swap(false) }, now)
		}()
		defer func() { endWatch(); <-watched }()
	}
	stats.stop(nil)
	if o.ready != nil {
		o.ready()
	}
	if o.inject != nil {
		go func() {
			select {
			case err := <-o.inject:
				fatal(err)
			case <-runCtx.Done():
			}
		}()
	}
	<-runCtx.Done()
	if ctx.Err() == nil && o.down != nil { // ended by an error: hold the mode before the table goes
		o.down()
	}
	// The stop: no new packet is queued once the table is gone; then the
	// ones still coming are answered, the workers drain, and only then the
	// queue closes (which drops what the kernel still holds).
	rmErr := q.endTable(ctx.Err() == nil)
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

// queueFlags are the queue's flags in a mode whose fail state is f: the
// socket's uid always, fail-open only when passesWhenFull. runQueue adds
// the conntrack where the kernel gives it (probeConntrack).
func queueFlags(f sensor.FailState) uint32 {
	flags := uint32(nfqueue.NfQaCfgFlagUIDGid)
	if passesWhenFull(f) {
		flags |= nfqueue.NfQaCfgFlagFailOpen
	}
	return flags
}

// The config message of the queue (linux/netfilter/nfnetlink_queue.h):
// NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG, and the attributes that change
// flags under a mask.
const (
	nfnlSubsysQueue = 3
	nfqnlMsgConfig  = 2
	nfqaCfgMask     = 4
	nfqaCfgFlags    = 5
)

// setFullAction switches the fail-open flag of the bound queue num on nf
// to the fail action of f, leaving its other flags. Only the socket bound
// to a queue may change it. The message asks no ack, as the reader of nf
// takes every message: a refusal reaches its error function.
func setFullAction(nf *nfqueue.Nfqueue, num uint16, f sensor.FailState) error {
	var flags uint32
	if passesWhenFull(f) {
		flags = nfqueue.NfQaCfgFlagFailOpen
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: nfqaCfgMask, Data: binary.BigEndian.AppendUint32(nil, nfqueue.NfQaCfgFlagFailOpen)},
		{Type: nfqaCfgFlags, Data: binary.BigEndian.AppendUint32(nil, flags)},
	})
	if err != nil {
		return err
	}
	// struct nfgenmsg: family AF_UNSPEC, version 0, res_id the queue (big endian).
	data := append([]byte{unix.AF_UNSPEC, 0}, binary.BigEndian.AppendUint16(nil, num)...)
	// The socket keeps the write deadline of the last verdict, which the
	// queue sets only for its own writes: once that is past, a send without
	// a deadline of its own times out at once.
	if err := nf.Con.SetWriteDeadline(time.Now().Add(verdictTimeout)); err != nil {
		return err
	}
	_, err = nf.Con.Send(netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(nfnlSubsysQueue<<8 | nfqnlMsgConfig), Flags: netlink.Request},
		Data:   append(data, attrs...),
	})
	return err
}

// switchAnswer is how long after a switch a refusal errno counts as the
// kernel's answer to it.
const switchAnswer = 2 * time.Second

// readError handles an error of the queue's reader and tells whether it
// goes on (0) or ends (1, after fatal). A read timeout and a full socket
// buffer (the kernel gave those packets the fail action) go on. So does
// the answer to a verdict for a packet the kernel no longer holds
// (packetGone): it lets go of every packet it holds when the table is
// written again for another mode, and TCP sends its SYN again. So does
// the kernel's refusal of a switch of the full queue's action: an error
// message with EPERM, ENODEV, EINVAL or EOPNOTSUPP while a switch is out
// (switchAnswer). The kernel kept the queue's earlier flags, and the
// switch is sent again. Any other error, also those errnos with no switch
// out, ends the queue; superviseQueue then holds the mode.
func (q *queue) readError(err error, fatal func(error)) int {
	var op *netlink.OpError
	switch {
	case errors.As(err, &op) && op.Timeout():
		return 0
	case errors.Is(err, unix.ENOBUFS):
		q.stats.count(&q.stats.lost)
		return 0
	case packetGone(err):
		q.stats.count(&q.stats.gone)
		return 0
	case refusalErrno(err) && q.switchOut():
		q.switchSent.Store(0)
		q.stats.count(&q.stats.switchRefused)
		q.resend.Store(true)
		if q.s != nil {
			q.stats.switched(!passesWhenFull(q.s.failState()), err)
			q.s.logf("zoyyad: queue: the kernel refused the full queue's action: %v; fail state %s; sent again", err, failName(q.s.failState()))
		}
		return 0
	}
	fatal(fmt.Errorf("reading the queue: %w", err))
	return 1
}

// endTable takes the queue's table away as the queue stops, unless it
// holds a strict mode (keepTable): then it stays, and with no reader it
// drops every new flow but the allow list until a queue runs again.
func (q *queue) endTable(byError bool) error {
	if q.s != nil {
		enabled := func() bool { return unitEnabled(q.s.logf) }
		if q.o.enabled != nil {
			enabled = q.o.enabled
		}
		switch endActionFor(q.s.failState(), byError, enabled) {
		case endKeep:
			q.s.logf("zoyyad: queue: its table stays and holds the strict mode: new flows but the allow list are dropped until a queue runs")
			return nil
		case endOpenThenRemove:
			q.s.logf("zoyyad: queue: the unit is disabled, so the strict mode opens: the fail map first, then the table")
			if err := q.s.writeOpen(); err != nil {
				q.s.logf("zoyyad: queue: opening the fail map: %v", err)
			}
		}
	}
	_, err := service.RemoveQueueTable(q.o.netns)
	return err
}

// refusalErrno tells whether err is an error message of the kernel with an
// errno nfnetlink_queue answers a config with.
func refusalErrno(err error) bool {
	var op *netlink.OpError
	if !errors.As(err, &op) {
		return false
	}
	var errno unix.Errno
	if !errors.As(op.Err, &errno) {
		return false
	}
	switch errno {
	case unix.EPERM, unix.ENODEV, unix.EINVAL, unix.EOPNOTSUPP:
		return true
	}
	return false
}

// packetGone tells whether err is the kernel's ENOENT: no packet of that id
// is held. nfnetlink_queue gives it for a verdict only, and only once it
// found the queue bound to this socket; a queue that is not bound answers
// ENODEV, and one bound to another socket EPERM, which end the queue.
func packetGone(err error) bool {
	var op *netlink.OpError
	return errors.As(err, &op) && errors.Is(op.Err, unix.ENOENT)
}

// probeQueueOffset puts the probe of probeConntrack on a queue number of
// its own, which no rule sends packets to, so the probe never holds one.
const probeQueueOffset = 1

// probeConntrack tells whether the kernel gives the queue each packet's
// conntrack: it binds a queue with that flag and lets it go. The kernel
// refuses the flag at bind time (EOPNOTSUPP, without nf_conntrack_netlink
// or CONFIG_NETFILTER_NETLINK_GLUE_CT); then root shares one lane.
func (q *queue) probeConntrack() bool {
	err := errors.New("switched off")
	if !q.o.noConntrack {
		err = bindConntrack(q.o.netns, q.o.num+probeQueueOffset)
	}
	if err != nil {
		q.sharedLane("conntrack for the queue (module nf_conntrack_netlink, CONFIG_NETFILTER_NETLINK_GLUE_CT)",
			fmt.Errorf("binding a queue with conntrack: %w", err))
		return false
	}
	return true
}

func bindConntrack(netns int, num uint16) error {
	nf, err := nfqueue.Open(&nfqueue.Config{NfQueue: num, NetNS: netns, MaxPacketLen: queueCopy,
		Copymode: nfqueue.NfQnlCopyPacket, Flags: nfqueue.NfQaCfgFlagUIDGid | nfqueue.NfQaCfgFlagConntrack,
		WriteTimeout: verdictTimeout})
	if err != nil {
		return err
	}
	defer nf.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return nf.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(error) int { return 1 })
}

// sharedLane records, in doctor and the log, that root's services share
// one lane for the lack of what, and the kernel's exact error.
func (q *queue) sharedLane(what string, err error) {
	q.stats.shared(what + " (" + err.Error() + ")")
	if q.s != nil {
		q.s.logf("zoyyad: queue: root's services share one lane: the kernel lacks %s: %v", what, err)
	}
}

// switchOut tells whether a switch went out within switchAnswer.
func (q *queue) switchOut() bool {
	at := q.switchSent.Load()
	return at != 0 && time.Since(time.Unix(0, at)) < switchAnswer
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
// (laneOf), and a packet of uid 0 to its unit's (unitLanes).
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
		if *a.UID == 0 && a.Ct != nil {
			if id := labelCgroup(*a.Ct); id != 0 {
				j.acct = q.units.lane(q.accounts(), id, j.at)
				q.stats.count(&q.stats.unitLane)
			}
		}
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
		summed  bool
	)
	defer func() {
		if recover() != nil {
			res, v, decided, summed = joinResult{Why: joinFailed}, undec, false, false
		}
		q.verdict(j.id, v)
		if summed {
			uid := ev.UID
			q.floods.add(&uid, sensor.DropOverProcess, j.at)
		} else {
			q.logDrop(v, ev, dec, decided)
		}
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
			o := q.judge(f, res, joined, undec, time.Now())
			v, ev, dec, decided, summed = o.v, o.ev, o.dec, o.decided, o.summed
		}
	}
}

// judged is what judge made of one joined flow.
type judged struct {
	v       sensor.Verdict
	ev      sensor.Event
	dec     sensor.Decision
	decided bool // the decider made dec
	summed  bool // dropped past its process's drops: logged in a summary
}

// judge decides the flow f whose join gave res, joined after it was
// taken, at now: dropped at once when its process is past procDrops in
// the window and was already denied f's destination in it, else by
// verdictOf; a drop of a proven process is counted with its destination.
func (q *queue) judge(f flow, res joinResult, joined time.Duration, undec sensor.Verdict, now time.Time) judged {
	k, limited := limitKey(res)
	if limited && q.procs.over(k, destOf(f), now) {
		return judged{v: sensor.Drop, ev: eventOf(f, res), summed: true}
	}
	dec, ev, decided := verdictOf(q.o.decider, f, res, joined, undec)
	if limited && dec.Verdict == sensor.Drop {
		q.procs.dropped(k, destOf(f), now)
	}
	return judged{v: dec.Verdict, ev: ev, dec: dec, decided: decided}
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
// closes or the kernel's queue is full, which then gives it the fail action.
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

// CloseFull sets the queue to drop what it cannot hold before a mode whose
// fail state f is closed is put in force, so no full queue passes a flow
// in the first half second of a strict mode. It returns once the switch
// went out, or after closeWait; release lets the queue follow the mode
// again and must be called once the mode is in force. An open f, or no
// queue that follows the mode, does nothing. A switch that fails is tried
// again by the queue's own loop.
func (s *Sensor) CloseFull(f sensor.FailState) (release func()) {
	none := func() {}
	ch := s.closeNow.Load()
	if !f.Closed || ch == nil {
		return none
	}
	r := closeRequest{f: f, key: tableFor(f, s.failResolvers()).key(),
		done: make(chan error, 1), release: make(chan struct{})}
	t := time.NewTimer(closeWait)
	defer t.Stop()
	select {
	case *ch <- r:
	case <-t.C:
		return none
	}
	select {
	case <-r.done:
	case <-t.C:
	}
	var once sync.Once
	return func() { once.Do(func() { close(r.release) }) }
}
