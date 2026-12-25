package daemon

import (
	"time"

	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
)

// Decide is the verdict on a flow the sensor holds (sensor.Decider): the
// rule that would decide it, with its names as they stand now, by the same
// steps as the row of its connect (names.Decide). A deny holds the flow
// back. So does an ask: ask is not built, and a flow nobody can be asked
// about is held back rather than let through. An allow, a hide or a notify
// lets it pass, and with no rule the mode in force decides, which lets it
// pass (the modes that hold back are not built). It starts no lookup: a
// name an allow rule needs is confirmed by the lookup its connect's row
// started, and until then the flow is decided by its address.
func (o *Observer) Decide(ev sensor.Event) sensor.Verdict {
	o.mu.Lock()
	out, _ := o.decide(ev, time.Now(), false, nil)
	o.mu.Unlock()
	if out.Matched && (out.Verdict == rules.ActionDeny || out.Verdict == rules.ActionAsk) {
		return sensor.Drop
	}
	return sensor.Accept
}
