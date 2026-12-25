package linux

import (
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// verdictOf is the verdict on the queued flow f whose join gave res, took
// after it was taken: the decider's. The decider gets the flow's own
// destination, and the program and names of the joined socket only when
// the join proved them (or found a kernel thread's connect, which the
// connection builder may name the kernel); any other join is an unknown
// program whose host names are not known. A flow with no decider, past the
// decision deadline, or with headers that could not be read gets undec,
// the verdict of the mode in force on a flow nothing decided.
func verdictOf(d sensor.Decider, f flow, res joinResult, took time.Duration, undec sensor.Verdict) sensor.Verdict {
	if d == nil || took > decisionDeadline || res.Why == joinNoPacket {
		return undec
	}
	var ev sensor.Event
	if res.Known() || res.Why == joinKernelThread {
		ev = res.Event
	}
	ev.Seen = time.Now()
	ev.IP, ev.Port, ev.Protocol = f.Dst.Addr().Unmap(), f.Dst.Port(), f.Proto
	return d.Decide(ev)
}

// programWhyNames name the causes of an unknown program on a joined
// socket, for doctor: the steps of sensor.Identify that failed.
var programWhyNames = [sensor.WhyProven]string{
	sensor.WhyGone:         "process gone",
	sensor.WhyNoExecRecord: "no exec record",
	sensor.WhyExeChanged:   "executable changed",
	sensor.WhyExecSince:    "exec since the connect",
	sensor.WhyRecordLost:   "exec record lost",
	sensor.WhyExeDiffers:   "executable differs",
	sensor.WhyNotOnHost:    "not on the host",
}
