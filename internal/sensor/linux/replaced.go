package linux

import (
	"fmt"

	"github.com/sgnd/zoyya/internal/sensor"
)

// replacedCheck is the doctor line of programs whose file was replaced or
// deleted while they ran, and that stayed unknown: notProven times because
// zoyyad had not proven that file before (it started after the upgrade),
// noBirth times because the file system keeps no birth time. Restarting
// such a program proves it again, so the line informs and is no fault.
func replacedCheck(notProven, noBirth uint64) sensor.Check {
	const name = "replaced programs"
	if notProven == 0 && noBirth == 0 {
		return sensor.Check{Name: name, Status: sensor.OK,
			Message: "no program whose file was replaced while it ran stayed unknown"}
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: fmt.Sprintf(
		"a program whose file was replaced or deleted while it ran stayed unknown %d time(s) because zoyyad had not proven "+
			"that file before, and %d time(s) because its file system keeps no birth time; restart such programs",
		notProven, noBirth)}
}
