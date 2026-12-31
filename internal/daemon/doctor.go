package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// doctor answers `doctor` with the checks the daemon can make: the folders
// and files it keeps, the record of changes, the last good copies and the
// platform sensor. The checks of the socket and of the daemon answering are
// the client's. A fault is a failed check with a fix; the command itself
// succeeds.
func (s *Server) doctor(ctx context.Context, _ Call) (any, *out.Error) {
	checks := []api.Check{
		s.checkStateFolder(),
		s.checkConfigFile("rules file", config.RulesFile),
		s.checkConfigFile("settings file", config.SettingsFile),
		s.checkInForce(ctx),
		s.checkAudit(ctx),
	}
	if s.cfg.Audit != nil {
		checks = append(checks, logRowsCheck(s.cfg.Audit.Stats()), pruneCheck(s.cfg.Audit.LastPrune(), s.cfg.Audit.Retention()),
			copiesCheck(s.cfg.Audit.KeptCopies(), s.cfg.Audit.OldCopyError()))
	}
	checks = append(checks,
		s.checkLastGood(),
	)
	if st, ok := s.cfg.Store.(interface{ Leftovers() []config.Leftover }); ok {
		checks = append(checks, leftoversCheck(st.Leftovers()))
	}
	checks = append(checks, s.checkPerson(ctx))
	if snap := s.configSnapshot(ctx); snap != nil && s.cfg.ProgramPath != nil {
		checks = append(checks, s.checkBarePrograms(snap))
	}
	checks = append(checks, s.sensorChecks()...)
	checks = append(checks, s.checkCountries())
	if s.cfg.Sensor != nil && s.cfg.Lookups != nil {
		checks = append(checks, lookupsCheck(s.cfg.Lookups.Counts()))
	}
	return api.DoctorData{Healthy: api.Healthy(checks), Checks: checks}, nil
}

// sensorChecks are the findings of the platform sensor, each named
// "sensor: <what>", or one line that this platform has none yet.
func (s *Server) sensorChecks() []api.Check {
	if s.cfg.Sensor == nil {
		return []api.Check{noSensor(runtime.GOOS)}
	}
	var checks []api.Check
	for _, c := range s.cfg.Sensor.Checks() {
		name := "sensor: " + c.Name
		switch c.Status {
		case sensor.OK:
			checks = append(checks, pass(name, c.Message))
			continue
		case sensor.NotInstalled:
			checks = append(checks, api.Check{Name: name, Status: api.CheckNotInstalled, Message: c.Message})
			continue
		}
		fix := c.Fix
		if fix == "" {
			fix = "Zoyya sees no connection on this system until this is put right"
		}
		checks = append(checks, fail(name, c.Message, fix))
	}
	return checks
}

// noSensor is the doctor line of a system zoyyad runs on without a sensor.
// On macOS the sensor (a Network Extension) is Coming soon.
func noSensor(goos string) api.Check {
	msg := "the platform sensor is not installed yet: Zoyya cannot see or hold connections until it is"
	if goos == "darwin" {
		msg = "the macOS sensor is Coming soon: until then Zoyya sees, records and blocks no connection on this Mac"
	}
	return api.Check{Name: "sensor", Status: api.CheckNotInstalled, Message: msg}
}

// lookupsCheck is the doctor line of the lookups that confirm host names.
// A name that failed is information, not a fault: its connection was
// decided by its address, which is the rule.
func lookupsCheck(c names.Counts) api.Check {
	return pass("name lookups", fmt.Sprintf("%d lookup(s) started since zoyyad started: %d name(s) confirmed, "+
		"%d not confirmed because the resolver answered without the address, %d because the lookup timed out or failed; "+
		"%d request(s) skipped because %d lookups ran already, %d because a process asked more than %d times in a second",
		c.Started, c.Confirmed, c.Failed, c.Errors, c.Full, names.MaxLookups, c.TooOften, names.LookupsPerProcess))
}

// logRowsCheck is the doctor line of the connection rows the log did not
// keep since zoyyad started: dropped at its queue, refused as invalid, or
// refused by the disk. Any of them is a fault: a connect that happened is
// not in the record. Folded and pruned rows are said, not faults.
func logRowsCheck(st store.Stats) api.Check {
	const name = "log rows"
	kept := fmt.Sprintf("%d connection row(s) written since zoyyad started, %d of them counted as repeats of a row before them; "+
		"%d removed by retention or the size cap", st.Written, st.Folded, st.Pruned)
	lost := st.Dropped + st.Invalid + st.Failed
	if lost == 0 {
		return pass(name, kept+"; none lost")
	}
	return fail(name, fmt.Sprintf("%d connection row(s) since zoyyad started are not in the log: %d dropped because the queue was full "+
		"or the log was closed, %d not valid, %d refused by the disk; %s", lost, st.Dropped, st.Invalid, st.Failed, kept),
		"look for a flood of connects in `zoyya connection list --group program --since 1h`, and for disk faults with `zoyya service read`")
}

// copiesCheck is the doctor line of the copies of the log from before a
// migration. A copy zoyyad could not remove is a fault: its connection rows
// outlive the retention. The log itself is fine, and the next start tries
// again.
// A copy of this version or a newer one, which a downgrade leaves, is kept
// on purpose and named.
func copiesCheck(kept []string, err error) api.Check {
	const name = "log copies"
	if err == nil {
		if len(kept) > 0 {
			return pass(name, "no older copy from before a migration is left; kept, of this version or a newer one: "+strings.Join(kept, ", "))
		}
		return pass(name, "no copy from before a migration is left")
	}
	return fail(name, fmt.Sprintf("a copy of the log from before a migration is left, so its connection rows outlive the retention: %v", err),
		"restart zoyyad with `sudo zoyya service stop` and `sudo zoyya service start` to try again, and read why with `zoyya service read`")
}

// pruneCheck is the doctor line of the last prune of the log. A prune that
// failed, or left the audit whole because of the clock, is a fault.
func pruneCheck(p store.PruneState, retention time.Duration) api.Check {
	const name = "log prune"
	keep := fmt.Sprintf("connections are kept %s", spanText(retention))
	switch {
	case p.At.IsZero():
		return pass(name, keep+"; no prune ran yet")
	case errors.Is(p.Err, store.ErrClockWrong):
		return fail(name, fmt.Sprintf("%v; nothing was removed by time at %s", p.Err, p.At.UTC().Format(time.RFC3339)),
			"set the clock of this machine right, then restart zoyyad with `sudo zoyya service stop` and `sudo zoyya service start`")
	case p.Err != nil:
		return fail(name, fmt.Sprintf("the prune at %s did not finish: %v", p.At.UTC().Format(time.RFC3339), p.Err),
			"check the clock of this machine, then read the log with `zoyya service read`")
	}
	r := p.Result
	msg := fmt.Sprintf("%s; the prune at %s removed %d connection(s), %d question(s), %d traffic row(s) and %d audit row(s); the log holds %d bytes",
		keep, p.At.UTC().Format(time.RFC3339), r.Connections, r.Requests, r.Traffic, r.Audit, r.Bytes)
	if !p.SizeAt.IsZero() {
		msg += fmt.Sprintf("; the audit was last pruned for size at %s", p.SizeAt.UTC().Format(time.RFC3339))
	}
	if r.AuditFull {
		return fail(name, msg+"; the audit is full: only changes inside the year are left, so an account past its share of read rows gets one read row a day for each command and scope",
			"read the changes with `zoyya audit list`; the oldest go when they pass a year")
	}
	if r.OverCap {
		return fail(name, msg+", over the size cap even with no connection left",
			"the audit and the kept data fill the cap: free disk space and read the log with `zoyya service read`")
	}
	return pass(name, msg)
}

// spanText is a retention as days, or hours under a day.
func spanText(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// checkInForce names the settings the files set that this release does not
// apply. They are kept, not a fault: they apply in the release that builds
// them.
func (s *Server) checkInForce(ctx context.Context) api.Check {
	const name = "settings in force"
	snap := s.configSnapshot(ctx)
	if snap == nil {
		return api.Check{Name: name, Status: api.CheckNotInstalled, Message: "zoyyad has no configuration loaded"}
	}
	names := snap.NotInForce()
	if len(names) == 0 {
		return pass(name, "every setting the files set is in force")
	}
	return api.Check{Name: name, Status: api.CheckNotInstalled,
		Message: strings.Join(names, ", ") + ": " + config.NotInForceText + "; until then every connection passes and is logged"}
}

// checkCountries is the doctor line of the country database. A missing
// file is not a fault: every address is then in the country "unknown".
func (s *Server) checkCountries() api.Check {
	const name = "country database"
	switch db := s.cfg.Countries; {
	case db != nil:
		msg := "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0"
		if !db.Built.IsZero() {
			msg += ", data of " + db.Built.Format("2006-01")
		}
		return pass(name, msg)
	case s.cfg.CountriesProblem != nil:
		return fail(name, "the country database did not open: "+s.cfg.CountriesProblem.Error(),
			"reinstall the zoyya package; until then every address is in the country unknown")
	}
	return api.Check{Name: name, Status: api.CheckNotInstalled,
		Message: "the country database is missing: every address is in the country unknown"}
}

func fail(name, message, fix string) api.Check {
	return api.Check{Name: name, Status: api.CheckFail, Message: message, Fix: fix}
}

func pass(name, message string) api.Check {
	return api.Check{Name: name, Status: api.CheckOK, Message: message}
}

func (s *Server) checkStateFolder() api.Check {
	const name = "state folder"
	p := s.cfg.Paths.State
	if p == "" {
		return fail(name, "no state folder is set", "start zoyyad with its default folders")
	}
	if err := config.CheckFolder(p, s.cfg.Owner); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(name, fmt.Sprintf("%s is not there", p), "restart zoyyad: it makes the folder with mode 0700")
		}
		return fail(name, err.Error(), "make the folder and every folder above it owned by root and closed to other accounts")
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return fail(name, err.Error(), "restart zoyyad")
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return fail(name, fmt.Sprintf("%s has mode %04o, not 0700", p, perm), "run `sudo chmod 700 "+shellQuote(p)+"`")
	}
	return pass(name, p+" is mode 0700 and owned by root")
}

// checkConfigFile looks at the trust of one config file and at what the
// store made of it.
func (s *Server) checkConfigFile(name, file string) api.Check {
	path := filepath.Join(s.cfg.Paths.Dir, file)
	fix := "run `sudo chown root " + shellQuote(path) + " && sudo chmod 644 " + shellQuote(path) + "`"
	err := config.CheckFile(path, s.cfg.Owner)
	absent := errors.Is(err, fs.ErrNotExist)
	switch {
	case absent:
	case err != nil:
		return fail(name, err.Error(), fix)
	}
	if snap := s.configSnapshot(context.Background()); snap != nil {
		if st, ok := snap.File(file); ok {
			for _, p := range st.Problems {
				if strings.HasPrefix(p, config.ProblemUnrecorded) || strings.HasPrefix(p, config.ProblemHeld) {
					return fail(name, p, "fix the log first: the audit chain check says why. Until it takes rows, only changes that tighten apply, and no command applies any")
				}
			}
			if len(st.Problems) > 0 {
				return fail(name, st.Problems[0], "fix the file, then run `zoyya doctor` again; the last good content stays in force until then")
			}
			if len(st.Held) > 0 {
				return fail(name, fmt.Sprintf("%d part(s) of a hand edit are held because they loosen", len(st.Held)), "run `"+st.Import+"` to apply them, or edit the file again")
			}
		}
	}
	if absent {
		return pass(name, "there is no "+file+": the install defaults are in force")
	}
	return pass(name, path+" is a regular file owned by root that others cannot write")
}

func (s *Server) checkAudit(ctx context.Context) api.Check {
	const name = "audit chain"
	if s.cfg.Audit == nil {
		msg := "the log is not open"
		if s.cfg.LogProblem != nil {
			msg += ": " + s.cfg.LogProblem.Error()
		}
		return fail(name, msg, "zoyyad cannot record changes, so it refuses them: fix the cause named here, then restart zoyyad")
	}
	res, err := s.cfg.Audit.Check(ctx)
	var ce *store.ChainError
	switch {
	case errors.As(err, &ce):
		return fail(name, ce.Error(), "keep the database as it is for review, and run `zoyya audit check` to see the first row that does not check")
	case err != nil:
		return fail(name, "the log cannot be read", "read the log with `zoyya service read`")
	}
	return pass(name, fmt.Sprintf("%d rows check, up to row %d", res.Rows, res.Head.Seq))
}

// checkPerson says what the person check of this machine is, what it stops
// and what it cannot stop. A typed code is weaker than a password, not a
// fault of the install: it passes and says so. A system with no person
// check built yet shows it as not installed; a check that can run nothing
// fails.
func (s *Server) checkPerson(ctx context.Context) api.Check {
	const name = "person check"
	if s.cfg.Person == nil {
		return api.Check{Name: name, Status: api.CheckNotInstalled,
			Message: "the person check of this system is not installed yet: no person-tier change can be confirmed until it is"}
	}
	p := s.personData(ctx)
	msg := p.Kind + ": it stops " + p.Stops + "; it cannot stop " + p.CannotStop
	switch p.Kind {
	case "polkit":
		return pass(name, msg)
	case "terminal":
		return pass(name, "terminal only, "+msg+" ("+p.Problem+")")
	}
	return fail(name, "none: "+p.Problem+", so no person-tier change can be confirmed",
		"on Linux, install polkit 125 or newer, or run Zoyya from a terminal; zoyyad asks there")
}

// leftoversCheck is the doctor line of the temporary files an interrupted
// write left. They change nothing in force. zoyyad removes its own at each
// start; anything else under such a name it leaves for a person to look at.
func leftoversCheck(left []config.Leftover) api.Check {
	const name = "temporary files"
	if len(left) == 0 {
		return pass(name, "no interrupted write left a temporary file beside the config files or their last good copies")
	}
	var own, other []string
	for _, l := range left {
		if l.Err == nil {
			own = append(own, l.Path)
		} else {
			other = append(other, l.Err.Error())
		}
	}
	var msg, fix []string
	if len(own) > 0 {
		msg = append(msg, "an interrupted write left "+strings.Join(own, ", ")+", which zoyyad does not read")
		fix = append(fix, "restart zoyyad with `sudo zoyya service stop` and `sudo zoyya service start`: it removes its own temporary files at the start")
	}
	if len(other) > 0 {
		msg = append(msg, "zoyyad did not remove a file with the name of a temporary file: "+strings.Join(other, "; "))
		fix = append(fix, "look at each file named, and remove it by hand when nothing needs it")
	}
	return fail(name, strings.Join(msg, "; "), strings.Join(fix, "; "))
}

func (s *Server) checkLastGood() api.Check {
	const name = "last good copy"
	dir := filepath.Join(s.cfg.Paths.State, config.LastGoodDir)
	for _, file := range []string{config.RulesFile, config.SettingsFile} {
		err := config.CheckFile(filepath.Join(dir, file), s.cfg.Owner)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fail(name, "there is no last good copy of "+file, "restart zoyyad: it keeps a copy after each good load")
		case err != nil:
			return fail(name, err.Error(), "restart zoyyad: it writes the copy again")
		}
	}
	return pass(name, "zoyyad keeps a copy of the rules and the settings that last loaded")
}
