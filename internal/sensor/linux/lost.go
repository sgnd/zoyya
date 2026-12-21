package linux

import (
	"fmt"

	"github.com/sgnd/zoyya/internal/sensor"
)

// lostMap is the per-CPU count of connects the programs could not put on
// the ring "conn" because it was full. The connect goes on; only its log
// row is lost.
const lostMap = "conn_lost"

// lostCheck is the doctor line of the records lost since the programs were
// attached: n is the sum over every CPU, err why it could not be read.
func lostCheck(n uint64, err error) sensor.Check {
	const name = "lost records"
	switch {
	case err != nil:
		return sensor.Check{Name: name, Message: "the count of lost records cannot be read: " + err.Error(),
			Fix: "restart zoyyad; if the count still cannot be read, report it"}
	case n > 0:
		return sensor.Check{Name: name,
			Message: fmt.Sprintf("%d connect(s) since zoyyad started are not in the log: the ring was full", n),
			Fix:     "zoyyad read the ring slower than connects came; if the count keeps growing, report it with the load of the machine"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: "no connect was lost since zoyyad started"}
}
