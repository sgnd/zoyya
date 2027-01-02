// Package sensor is the seam between zoyyad and the part of each platform
// that sees connections: the Sensor interface, the Event it reports, and the
// proof of a program's identity that every platform shares. It has no
// platform code; internal/sensor/linux fills it on Linux, and Fake in tests.
//
// This step only observes outgoing connects and sends: a sensor reports
// them, with the program and the parents it could prove and the host names
// DNS answers gave for the address, and holds or denies nothing.
package sensor

import (
	"context"
	"net/netip"
	"time"
)

// Event is one outgoing connect, or one send with an address on a UDP
// socket that is not connected, that the sensor saw.
type Event struct {
	Seen    time.Time
	Process ProcessKey
	Program Program
	// Parents are the processes that started this one, the nearest first,
	// each with its program as far as it was proven.
	Parents []Parent
	// ParentsKnown tells that Parents is the whole chain, up to the first
	// process of the system. When it is false, processes the sensor does not
	// know may stand above the last parent.
	ParentsKnown bool
	UID, GID     uint32
	// Comm is the name the process gave itself: shown, never matched.
	Comm     string
	CgroupID uint64
	Cookie   uint64 // the socket's, for its whole life
	// Netns is the cookie of the socket's network namespace, the one it
	// lives in whatever the process did after.
	Netns    uint64
	IP       netip.Addr
	Port     uint16
	Protocol uint8 // 6: TCP, 17: UDP
	// Send: a send with an address on a UDP socket that is not connected.
	// Otherwise a connect. A send on a connected socket is not seen: the
	// kernel runs no hook for it, and the socket's last connect names who
	// connected it (Socket).
	Send bool
	// KernelSocket: the kernel made the socket for itself. MPTCP subflows,
	// SMC's TCP socket and tunnels are such sockets, often on behalf of a
	// program, so the flag alone names no program.
	KernelSocket bool
	// KernelThread: a kernel thread ran the hook. The process fields are
	// that thread's, and no program of an account stands behind them here.
	KernelThread bool
	// MPTCP: the socket is an MPTCP subflow. MPTCPCookie is the cookie of
	// the MPTCP socket the program opened, whose owner the subflow acts for;
	// 0 when the kernel gave none.
	MPTCP       bool
	MPTCPCookie uint64
	// Names are the host names DNS answers gave for IP: the one this
	// process asked for first, then the ones others asked for, the newest
	// first. Each is a claim until zoyyad confirms it with a lookup of its
	// own, so before that a name may only tighten a verdict.
	Names []Name
	// NamesWhole tells that Names holds every name DNS answers gave for IP
	// that the sensor keeps, as far as the connect's account goes: none of
	// that account's DNS records was lost for as long as a name is kept.
	// When it is false (names off, a record of the account lost), a name of
	// IP may be missing, so the host is not known, not absent.
	NamesWhole bool
}

// Name is one host name a DNS answer gave for an address.
type Name struct {
	Host string // lower case, without the final dot
	// Own: the process of the event asked for this name itself.
	Own bool
	TTL uint32 // of the answer, in seconds
}

// KernelSockets is what one run of the kernel's UDP socket iterator found
// in one network namespace: the UDP sockets the kernel made for itself and
// no hook saw, such as a WireGuard or VXLAN tunnel that sends below every
// hook. Left out are the sockets a hook saw (marked, or listed as not
// marked) and rxrpc's, which it makes at bind, before any send.
type KernelSockets struct {
	Cookies []uint64
	// Full: a hook could not mark a socket it saw and found no room to
	// list it, so a socket in Cookies may be one a hook saw. No cookie may
	// then count as the kernel's own.
	Full bool
}

// Socket is what the kernel holds of one TCP or UDP socket, from its
// creation to its release.
type Socket struct {
	Cookie uint64
	Netns  uint64 // the cookie of its network namespace
	// Created: the sensor saw the socket made. A socket made before the
	// programs were loaded is known from its first connect only.
	Created bool
	// Connected: the socket has a last connect, and Last is it, with the
	// program of the process that made it. That program is unknown when
	// the process ran exec since (WhyExecSince): it may now send on a
	// socket the old program connected. There is no time limit: a connected
	// UDP socket sends with no hook, so its next packet may come hours after
	// its connect.
	Connected bool
	Last      Event
	// LastTime is the kernel's time of the last connect, in ns since boot.
	// Last carries no host names: the kernel keeps none.
	LastTime uint64
}

// Sink takes what a sensor sees.
type Sink interface {
	// Observe records one connection. It never blocks.
	Observe(ev Event)
}

// Traffic is what one socket sent and received, from the IP header on,
// since the sensor last read it.
type Traffic struct {
	At time.Time // when the sensor read it
	// Program is the program of the last connect or send on the socket
	// that the sensor saw, or of the last connect the kernel holds of it;
	// unknown (WhyGone) when it knows neither, as for a socket another
	// host connected to, or one that connected before the sensor ran.
	Program Program
	Comm    string // the name of that process; "" when Program is not known
	// UID is the account of that process, or the socket's owner when the
	// program is not known.
	UID      uint32
	Up, Down uint64
}

// TrafficEvery is how often a sensor reads the byte counts.
const TrafficEvery = 15 * time.Second

// TrafficSink is a sink that takes byte counts. A sensor whose sink is one
// gives it the counts of each read, about every TrafficEvery, from a
// goroutine of its own: Traffic may wait for a write, and no connect waits
// for it.
type TrafficSink interface {
	Traffic(ts []Traffic)
}

// SilentSink is a TrafficSink that also takes the UDP sockets whose
// connect sent nothing: each closed before a read of the byte counts that
// holds no byte it sent, and the counts dropped nothing. glibc connects a
// UDP socket to each address of a name to sort them, and closes it unused.
// A socket is named once, from the traffic goroutine, and never while byte
// counting is off, after the counts were full, or once it stayed open
// about 30 seconds.
type SilentSink interface {
	Silent(cookies []uint64)
}

// Verdict is what happens to a flow the sensor holds.
type Verdict uint8

// The verdicts. The zero value lets the flow pass.
const (
	Accept Verdict = iota
	Drop
)

func (v Verdict) String() string {
	if v == Drop {
		return "drop"
	}
	return "accept"
}

// Decider decides the flows a sensor holds. A sink that is also a Decider
// gets each held flow: its event names the program when the sensor proved
// it, and only the flow's addresses when it did not (an unknown program).
// Decide is called from several goroutines at once and must not block.
type Decider interface {
	Decide(ev Event) Decision
}

// Decision is a Decider's verdict and what decided it, as the log names
// it: By is "rule", "mode" or "list"; a rule's verdict ("deny", "ask",
// "allow"), origin and number are set only when By is "rule".
type Decision struct {
	Verdict     Verdict
	By          string
	RuleVerdict string
	RuleOrigin  string
	RuleNumber  int
}

// DropCause is why a sensor dropped a flow it held.
type DropCause uint8

// The causes of a drop.
const (
	// DropDecided: the Decider dropped it.
	DropDecided DropCause = iota
	// DropFail: nothing decided it in time, and the fail action of the
	// mode in force drops it (late, or its headers could not be read).
	DropFail
	// DropOverShare: its account held its whole share of the queue.
	DropOverShare
	// DropQueueFull: the queue was full, and the fail action of the mode
	// in force drops it.
	DropQueueFull
	// DropOverProcess: its process was dropped its limit of times in the
	// window, so it was dropped at once without a decision.
	DropOverProcess
)

// DropSummary counts the flows of one account dropped for one cause, at
// once, between First and Last: as they came, never joined, so neither
// their program nor their destination is known; or, for DropOverProcess,
// past their process's limit, summed per account so a flood of one
// process writes a few rows, not one per packet.
type DropSummary struct {
	UID         uint32
	UIDKnown    bool // false: a kernel socket, or past the summary's bound
	Cause       DropCause
	Count       uint64
	First, Last time.Time
}

// DropLogger logs the flows a sensor drops. A sink that is also a
// DropLogger gets each held flow the sensor dropped, with the event the
// verdict was made on (the program only when the sensor proved it) and,
// for DropDecided, the Decider's decision at that moment; and, for the
// flows dropped as they came, one summary per account and cause per
// interval. Both are called from several goroutines at once and must not
// block.
type DropLogger interface {
	Dropped(ev Event, d Decision, cause DropCause)
	DroppedMany(s DropSummary)
}

// Status is how one finding of a sensor stands.
type Status uint8

// The statuses of a Check. The zero value is Fail, so a check whose status
// nobody set counts as a fault.
const (
	Fail         Status = iota
	OK                  // the check passed
	NotInstalled        // a part that comes later: not a fault
)

// Check is one finding of a sensor about the system it runs on, for
// `doctor`.
type Check struct {
	Name    string
	Status  Status
	Message string
	Fix     string // how to put a failed check right; empty otherwise
}

// NamesCompleteCheck is the name of the check that says whether host names
// may be missing after a DNS loss; `status` shows its message too.
const NamesCompleteCheck = "complete host names"

// QueueCheckName is the doctor line of the queue that holds each new flow
// for a decision. It fails while a queue that ended keeps a strict mode in
// its drop state, and status then says the service is degraded.
const QueueCheckName = "queue"

// ProgramsCheckName is the doctor line that fails while the sensor's
// programs do not run; status then says the service is degraded.
const ProgramsCheckName = "programs"

// Sensor is the platform's eyes.
type Sensor interface {
	// Run sees connections and gives each one to sink until ctx ends. It
	// returns why it could not start or stopped early, nil when ctx ended.
	Run(ctx context.Context, sink Sink) error
	// Checks are what the sensor found about the system, so far.
	Checks() []Check
}

// Beater is a sensor whose kernel part takes the heartbeat of zoyyad's
// decision loop: once the heartbeat is older than 3 seconds, the kernel
// applies the mode's fail action on its own (on Linux, the fail map).
type Beater interface {
	// Beat writes the heartbeat for this instant. Only the decision loop
	// calls it, after each pass.
	Beat() error
}

// Armer is a sensor whose kernel part holds a fail state of its own: the
// state that applies when zoyyad is gone. zoyyad tells systemd it is ready
// only once the fail state is in force, so at boot the network is set up
// after it (network-pre.target).
type Armer interface {
	// Armed is closed once the fail state is in force in the kernel, or
	// once Run has ended without putting it there.
	Armed() <-chan struct{}
}

// FullCloser is a sensor whose queue passes what it cannot hold in a mode
// that fails open: before a mode that fails closed is put in force, zoyyad
// has it drop instead, so the strict mode holds from its first instant.
type FullCloser interface {
	// CloseFull switches the queue to the closed fail state f and returns
	// once that went out (or after a short bound); release is called once
	// the mode is in force.
	CloseFull(f FailState) (release func())
}

// FailState is the fail state of the mode in force: what the kernel does
// with a connection while zoyyad does not answer.
type FailState struct {
	// Closed: the mode fails closed (silent-deny, block-all): only the fail
	// allow list passes. Else every connection passes, but the standing
	// deny map's.
	Closed bool
	// AllowDNS: the fail allow list holds port 53 of the resolvers the
	// machine is configured to use (allow-dns).
	AllowDNS bool
	// AllowLocalhost: the fail allow list holds loopback (allow-localhost).
	AllowLocalhost bool
	// DropUndecided: the mode in force holds back what no rule allows, so a
	// running zoyyad drops a flow it could not decide. It is set without
	// Closed only while block-all waits for its confirmation: the kernel
	// then still opens when zoyyad is gone, as the mode that comes back
	// does. Nothing the kernel holds depends on it.
	DropUndecided bool
}

// FailPolicy is a sink that tells the fail state of the mode in force,
// read from the files with their trust check. A sensor whose sink is a
// FailPolicy holds that fail state; without one, the open one.
type FailPolicy interface {
	FailState() FailState
}

// Fake is a sensor that reports the events it is given, then waits for ctx.
type Fake struct {
	Events []Event
	Found  []Check
}

// Run gives each event to sink, then waits until ctx ends.
func (f *Fake) Run(ctx context.Context, sink Sink) error {
	for _, ev := range f.Events {
		sink.Observe(ev)
	}
	<-ctx.Done()
	return nil
}

// Checks returns Found.
func (f *Fake) Checks() []Check { return append([]Check(nil), f.Found...) }
