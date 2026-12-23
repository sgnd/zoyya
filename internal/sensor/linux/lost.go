package linux

import (
	"fmt"

	"github.com/sgnd/zoyya/internal/sensor"
)

// The per-CPU counts of records the programs could not put on the ring
// "events" because it was full. The connect or the process goes on; only
// its record is lost.
const (
	// connLostMap counts connect records: each is a connect with no log row.
	connLostMap = "conn_lost"
	// procLostMap counts exec and fork records: after a loss, every parent
	// held then shows as not known until its next exec.
	procLostMap = "proc_lost"
	// sendSkippedMap counts send records the programs left off a ring that
	// was over half full, to keep room for connect and process records.
	sendSkippedMap = "send_skipped"
	// connLostTimeMap holds, per CPU, when that CPU last lost a connect or
	// send record or left a send off the ring, in ns since boot
	// (CLOCK_BOOTTIME). Each loss of the two counts above stamps it.
	connLostTimeMap = "conn_lost_time"
)

// lostCheck is the doctor line of the connect records lost since the
// programs were attached: n is the sum over every CPU, err why it could not
// be read.
func lostCheck(n uint64, err error) sensor.Check {
	return lostLine("lost records", n, err,
		fmt.Sprintf("%d connect(s) since zoyyad started are not in the log: the ring was full", n),
		"no connect was lost at the kernel ring since zoyyad started; the log rows line says what the log kept")
}

// lostProcCheck is the doctor line of the exec and fork records lost.
func lostProcCheck(n uint64, err error) sensor.Check {
	return lostLine("lost process records", n, err,
		fmt.Sprintf("%d exec or fork record(s) since zoyyad started were lost: the ring was full, and each parent held then shows as not known until its next exec", n),
		"no exec or fork record was lost since zoyyad started")
}

// sendSkippedCheck is the doctor line of the send records left off the
// ring since the programs were attached. Skipping is the guard that keeps
// room for connect and process records, so a count above zero is shown but
// is not a fault: a busy UDP server would otherwise never look healthy. A
// count that cannot be read is a fault.
func sendSkippedCheck(n uint64, err error) sensor.Check {
	const name = "skipped send records"
	if err != nil || n == 0 {
		return lostLine(name, n, err, "", "no UDP send was left off the kernel ring since zoyyad started")
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: fmt.Sprintf(
		"%d UDP send(s) since zoyyad started are not in the log: the ring was over half full, "+
			"and its other half is kept for connects, execs and forks", n)}
}

func lostLine(name string, n uint64, err error, lost, none string) sensor.Check {
	switch {
	case err != nil:
		return sensor.Check{Name: name, Message: "the count of " + name + " cannot be read: " + err.Error(),
			Fix: "restart zoyyad; if the count still cannot be read, report it"}
	case n > 0:
		return sensor.Check{Name: name, Message: lost,
			Fix: "zoyyad read the ring slower than the kernel wrote it; if the count keeps growing, report it with the load of the machine"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: none}
}
