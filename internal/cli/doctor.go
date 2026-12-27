package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// runDoctor tests the install and says how to fix each fault. The checks of
// the socket folder and of zoyyad answering are made here; the others are
// zoyyad's, which it reads from the folders it keeps. A fault is a failed
// check with a fix and the command still succeeds, so the table is always
// read. When zoyyad does not answer, the command says so with the exit code
// of SERVICE_UNREACHABLE and still gives the checks it could make.
func runDoctor(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	a := c.ask("doctor", nil, false, readTimeout)
	if !a.reached() {
		checks := unreachableChecks(a.cause)
		return Result{Data: api.DoctorData{Healthy: false, Checks: checks}, Text: doctorText(checks)}, a.err
	}
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.DoctorData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	checks := append([]api.Check{
		{Name: "socket folder", Status: api.CheckOK, Message: "the socket and its folder belong to root and others cannot change them"},
		{Name: "daemon", Status: api.CheckOK, Message: "zoyyad answers"},
	}, d.Checks...)
	return Result{Data: api.DoctorData{Healthy: api.Healthy(checks), Checks: checks}, Text: doctorText(checks)}, nil
}

// unreachableChecks are the checks the command line can make alone when
// zoyyad gives no answer.
func unreachableChecks(cause error) []api.Check {
	var oe *out.Error
	if errors.As(cause, &oe) && oe.Code == string(out.PlatformUnsupported) {
		// Windows today: the command line is built, zoyyad and the sensor
		// are not, so nothing is a fault to fix.
		return []api.Check{
			{Name: "daemon", Status: api.CheckNotInstalled, Message: "zoyyad does not run on this system yet: Coming soon"},
			{Name: "sensor", Status: api.CheckNotInstalled, Message: "the sensor for this system is Coming soon: Zoyya cannot see or hold connections here until it is"},
		}
	}
	var de *DialError
	if errors.As(cause, &de) && de.Untrusted {
		return []api.Check{
			{Name: "socket folder", Status: api.CheckFail, Message: plain(cause.Error()),
				Fix: "make the socket folder and the socket belong to root, with no write for other accounts; Zoyya does not talk to a socket it cannot trust"},
			{Name: "daemon", Status: api.CheckFail, Message: "not tried: the socket is not trusted",
				Fix: "fix the socket folder first, then run `zoyya doctor` again"},
		}
	}
	return []api.Check{
		{Name: "socket folder", Status: api.CheckOK, Message: "no fault was found in the socket folder"},
		{Name: "daemon", Status: api.CheckFail, Message: "zoyyad does not answer: " + plain(cause.Error()),
			Fix: "install the service with `sudo zoyya service install`, or start it with `sudo zoyya service start`, then run `zoyya doctor` again"},
	}
}

func doctorText(checks []api.Check) string {
	var b strings.Builder
	width := 0
	for _, c := range checks {
		width = max(width, len(c.Name))
	}
	failed := 0
	for _, c := range checks {
		mark := "ok"
		switch c.Status {
		case api.CheckFail:
			mark, failed = "FAIL", failed+1
		case api.CheckNotInstalled:
			mark = "not installed"
		}
		fmt.Fprintf(&b, "%-13s  %-*s  %s\n", mark, width, plain(c.Name), plain(c.Message))
		if c.Fix != "" {
			fmt.Fprintf(&b, "%-13s  %-*s  fix: %s\n", "", width, "", plain(c.Fix))
		}
	}
	if failed == 0 {
		b.WriteString("Nothing that was checked is wrong.\n")
	} else {
		fmt.Fprintf(&b, "%d check(s) failed.\n", failed)
	}
	return b.String()
}
