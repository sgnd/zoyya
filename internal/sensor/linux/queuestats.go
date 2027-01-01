package linux

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// queueCheckName is the doctor line of the queue.
const queueCheckName = sensor.QueueCheckName

// errQueueNotStarted: the queue has not started yet.
var errQueueNotStarted = errors.New("it has not started yet")

// errQueueStopped: the queue stopped with the sensor, and its table is gone.
var errQueueStopped = errors.New("it stopped, and its nft table is removed")

// latencyKept is how many of the latest verdict times the p99 is read from.
const latencyKept = 4096

// queueStats counts what the queue did: each join by how it ended, the
// packets given the fail action with no join because the workers were busy, the verdicts
// the kernel refused, and the time from taking a packet to its verdict.
type queueStats struct {
	mu        sync.Mutex
	why       [joinWhys]uint64
	program   [sensor.WhyProven]uint64 // joined sockets whose program is unknown, by the proof's cause
	dropped   uint64                   // flows the rules held back
	late      uint64                   // flows past the decision deadline, passed undecided
	busy      uint64                   // the fail action at once: every lane together full
	overShare uint64                   // dropped at once: the account held its share of the backlog
	unitLane  uint64                   // root's packets the queue gave their unit's lane (unitLanes)
	sharedBy  string                   // the kernel option whose lack keeps root's services on one lane; "" with lanes
	verdicts  uint64                   // verdicts sent
	refused   uint64                   // verdicts the kernel did not take
	gone      uint64                   // verdicts for packets the kernel no longer held (packetGone)
	lost      uint64                   // messages the kernel could not send to zoyyad (ENOBUFS): those packets got the fail action of the mode
	// switchFailed: switches of the full queue's action to the mode's that
	// could not be sent; each is tried again.
	switchFailed uint64
	// switchRefused: switches the kernel refused; it kept the earlier
	// action, and the switch is sent again.
	switchRefused uint64
	// strictPending is why the full queue's action of a strict mode has
	// not taken effect yet: the full queue still passes. nil once a switch
	// went out.
	strictPending error
	latencies     [latencyKept]time.Duration
	n             int // latencies written, up to latencyKept
	next          int
	off           error // why the queue does not run; nil while it does
}

// decided counts one flow: how its join ended, why its program is
// unknown when the join named a socket, its verdict, and its time.
func (s *queueStats) decided(res joinResult, v sensor.Verdict, took time.Duration, late bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res.Why < joinWhys {
		s.why[res.Why]++
	}
	if w := res.Event.Program.Why; res.Why == joinProven && w < sensor.WhyProven {
		s.program[w]++
	}
	if v == sensor.Drop {
		s.dropped++
	}
	if late && v == sensor.Accept {
		s.late++
	}
	s.latencies[s.next] = took
	s.next = (s.next + 1) % latencyKept
	s.n = min(s.n+1, latencyKept)
}

func (s *queueStats) count(field *uint64) {
	s.mu.Lock()
	*field++
	s.mu.Unlock()
}

// switched notes a switch of the full queue's action toward a strict
// mode (closed) or an open one: err is why it did not go out, or the
// kernel's refusal. Only a strict mode's switch that did not take effect
// leaves enforcement missing; a switch toward an open mode ends that, also
// when it failed, since an open mode passes a full queue by design.
func (s *queueStats) switched(closed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if closed && err != nil {
		s.strictPending = err
		return
	}
	s.strictPending = nil
}

// opened notes a queue opened with the flags of the mode in force: its
// full action matches that mode.
func (s *queueStats) opened() { s.switched(false, nil) }

// shared records that root's services share one lane, for the lack of the
// kernel option opt.
func (s *queueStats) shared(opt string) {
	s.mu.Lock()
	s.sharedBy = opt
	s.mu.Unlock()
}

func (s *queueStats) stop(err error) {
	s.mu.Lock()
	s.off = err
	s.mu.Unlock()
}

// p99 is the 99th percentile of the latest verdict times; 0 with none.
func (s *queueStats) p99() time.Duration {
	s.mu.Lock()
	l := slices.Clone(s.latencies[:s.n])
	s.mu.Unlock()
	return percentile(l, 99)
}

// percentile is the p-th percentile of l by the nearest rank; 0 for none.
func percentile(l []time.Duration, p int) time.Duration {
	if len(l) == 0 {
		return 0
	}
	slices.Sort(l)
	rank := (len(l)*p + 99) / 100 // ceil(len*p/100)
	return l[max(rank, 1)-1]
}

// check is the doctor line of the queue.
func (s *queueStats) check() sensor.Check {
	p99 := s.p99()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off != nil {
		return sensor.Check{Name: queueCheckName, Status: sensor.NotInstalled,
			Message: "the queue does not run, so every new flow passes undecided: " + s.off.Error()}
	}
	var unknown []string
	var total uint64
	for w, n := range s.why {
		total += n
		if n > 0 && joinWhy(w) != joinProven && joinWhy(w) != joinKernel {
			unknown = append(unknown, fmt.Sprintf("%s %d", joinWhy(w), n))
		}
	}
	for w, n := range s.program {
		if n > 0 {
			unknown = append(unknown, fmt.Sprintf("%s %d", programWhyNames[w], n))
		}
	}
	msg := fmt.Sprintf("%d new flow(s) decided by the rules, %d dropped, %d past the deadline and passed, p99 %s from queue to verdict; %d proven, %d the kernel's",
		total, s.dropped, s.late, p99, s.why[joinProven], s.why[joinKernel])
	if len(unknown) > 0 {
		msg += "; program unknown: " + strings.Join(unknown, ", ")
	}
	if s.overShare > 0 {
		msg += fmt.Sprintf("; dropped as their account held its share of the queue: %d", s.overShare)
	}
	if s.sharedBy != "" {
		msg += "; root's services share one lane of the queue: the kernel lacks " + s.sharedBy
	}
	if s.unitLane > 0 {
		msg += fmt.Sprintf("; root's flows in their unit's lane: %d", s.unitLane)
	}
	if s.busy+s.refused+s.lost > 0 {
		msg += fmt.Sprintf("; given the mode's fail action with no join: %d (workers busy), %d (kernel could not send); verdicts refused: %d", s.busy, s.lost, s.refused)
	}
	if s.gone > 0 {
		msg += fmt.Sprintf("; let go by the kernel before their verdict, as when the mode changes: %d", s.gone)
	}
	if s.switchFailed > 0 {
		msg += fmt.Sprintf("; the full queue's action could not follow the mode %d time(s), tried again", s.switchFailed)
	}
	if s.switchRefused > 0 {
		msg += fmt.Sprintf("; the kernel refused the full queue's action %d time(s) and kept the one before; sent again", s.switchRefused)
	}
	if s.strictPending != nil {
		return sensor.Check{Name: queueCheckName, Status: sensor.Fail,
			Message: "the strict mode is not in force on the queue, so a full queue still passes: " + s.strictPending.Error() +
				"; tried again every half second; " + msg}
	}
	return sensor.Check{Name: queueCheckName, Status: sensor.OK, Message: msg}
}
