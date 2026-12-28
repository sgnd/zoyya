package daemon

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/managed/fetch"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// What `service management show` says leaves the device, and what the
// rules do while zoyyad is stopped, in this release.
const (
	reportedText = "nothing: this release sends no report; the admin sees a device only through its own checks"
	stoppedText  = "fails open when stopped, unless the mode is silent-deny or block-all: " +
		"then the network stays closed but for DNS and localhost"
)

// releaseLimit is what this release does not do yet on the system goos, so
// that the honest limit is not read as more than the code does: no report
// leaves the device, and on macOS nothing enforces the rules yet.
func releaseLimit(goos string) string {
	text := "This release sends no report: while zoyyad is stopped, `zoyya service management check` " +
		"fails with SERVICE_UNREACHABLE (exit 4), and the admin's own checks see that."
	if goos == "darwin" {
		text += " On macOS zoyyad holds the policy but has no sensor and no firewall yet, so it blocks nothing."
	}
	return text
}

// policyFolder is the machine's policy folder: a path place must be in it.
func (s *Server) policyFolder() string {
	return filepath.Join(s.cfg.Paths.Dir, managed.Folder)
}

// fetch reads a policy from its place.
func (s *Server) fetch(ctx context.Context, p managed.Place) ([]byte, error) {
	if s.cfg.Fetch != nil {
		return s.cfg.Fetch(ctx, p)
	}
	return fetch.Fetcher{Folder: s.policyFolder(), Owner: s.cfg.Owner}.Fetch(ctx, p)
}

// held reads the managed state. A device with no state is not managed
// (nil, nil). A state that cannot be read is an error: the caller treats
// the device as managed, so a broken file never opens anything.
func (s *Server) held() (*managed.Device, error) {
	if s.cfg.Paths.State == "" {
		return nil, nil
	}
	d, err := managed.Load(s.cfg.Paths.State, s.cfg.Owner)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return d, err
}

// managedLocked is the refusal of a command that would drop or replace
// management on a managed device.
func managedLocked(d *managed.Device, what string) *out.Error {
	admin := "the admin of the policy"
	if d != nil && d.Policy().Admin != "" {
		admin = d.Policy().Admin
	}
	return out.Errf(out.ManagedLocked,
		"managed by "+admin+": ask them; a person with admin rights can end management with `sudo zoyya service management remove`",
		"this device is managed, so %s is refused", what)
}

// refuseWhileManaged answers MANAGED_LOCKED when the device is managed, or
// when its managed state cannot be read.
func (s *Server) refuseWhileManaged(what string) *out.Error {
	d, err := s.held()
	if err != nil {
		s.cfg.Log.Error("zoyyad could not read the managed state", "error", err)
		return managedLocked(nil, what)
	}
	if d != nil {
		return managedLocked(d, what)
	}
	return nil
}

// reload has the config store read the managed tier again at once, so a
// change of the state is in force before the answer.
func (s *Server) reload(ctx context.Context) {
	if r, ok := s.cfg.Store.(interface {
		Reload(context.Context) *config.Snapshot
	}); ok {
		r.Reload(ctx)
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// managementData describes d at now.
func (s *Server) managementData(d *managed.Device, now time.Time) api.ManagementData {
	if d == nil {
		return api.ManagementData{Managed: false}
	}
	p, l := d.Policy(), d.Linked()
	data := api.ManagementData{
		Managed: true, Admin: p.Admin, Place: string(l.Place), Ownership: l.Ownership,
		PolicyID: p.ID, Version: p.Version, IssuedAt: stamp(p.IssuedAt),
		LinkedAt: stamp(l.At), Fetched: stamp(l.Fetched), Good: stamp(l.Good), Result: l.Result,
		Stale: d.Stale(now), Expired: d.Expired(now),
		Mode: string(p.Rules.Mode), Rules: len(p.Rules.Rules), Settings: slices.Sorted(maps.Keys(p.Settings)),
	}
	if p.MaxAge > 0 {
		data.MaxAge = p.MaxAge.String()
	}
	if l.Place != "" {
		last := l.Fetched
		if last.IsZero() {
			last = l.At
		}
		data.NextPull = stamp(last.Add(managed.PullEvery))
	}
	for _, k := range d.Keys() {
		data.Keys = append(data.Keys, k.Fingerprint())
	}
	data.DeviceKey, data.DeviceKeyPublic = s.devicePublic()
	return data
}

// devicePublic is the fingerprint and public text of the device key, or
// nothing when there is none. It only reads: the key is made by add.
func (s *Server) devicePublic() (fingerprint, text string) {
	k, err := managed.LoadDeviceKey(s.cfg.Paths.State, s.cfg.Owner)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.cfg.Log.Error("zoyyad could not read the device key", "error", err)
		}
		return "", ""
	}
	p := k.Public()
	return p.Fingerprint(), p.String()
}

// heldOrRefuse reads the state for a read command.
func (s *Server) heldOrRefuse() (*managed.Device, *out.Error) {
	d, err := s.held()
	if err != nil {
		s.cfg.Log.Error("zoyyad could not read the managed state", "error", err)
		return nil, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`",
			"zoyyad cannot read the managed state; the device stays managed")
	}
	return d, nil
}

// managementShow says who manages the device, what is locked, what is
// reported, what happens while zoyyad is stopped, and the honest limit.
func (s *Server) managementShow(_ context.Context, c Call) (any, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return nil, oe
	}
	d, oe := s.heldOrRefuse()
	if oe != nil {
		return nil, oe
	}
	data := s.managementData(d, s.now())
	if d != nil {
		data.Reported, data.Stopped = reportedText, stoppedText
	}
	data.Limit = managed.HonestLimit
	data.Release = releaseLimit(runtime.GOOS)
	return data, nil
}

// managementStatus says which policy is held, its age, and the last fetch.
func (s *Server) managementStatus(_ context.Context, c Call) (any, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return nil, oe
	}
	d, oe := s.heldOrRefuse()
	if oe != nil {
		return nil, oe
	}
	return s.managementData(d, s.now()), nil
}

// managementCheck fails when no good policy reached the device in time: no
// good fetch within StaleAfter, or the held policy past its policy-max-age.
// The held policy stays in force either way. A device that is not managed
// passes: there is nothing to compare.
func (s *Server) managementCheck(_ context.Context, c Call) (any, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return nil, oe
	}
	d, oe := s.heldOrRefuse()
	if oe != nil {
		return nil, oe
	}
	data := s.managementData(d, s.now())
	hint := "the held policy stays in force; run `zoyya service management status` to see the last fetch"
	switch {
	case data.Expired:
		return nil, out.Errf(out.ManagedUnreachable, hint,
			"the held policy (version %d) is past its policy-max-age of %s, or the clock is before the newest time this device has seen",
			data.Version, data.MaxAge)
	case data.Stale:
		return nil, out.Errf(out.ManagedUnreachable, hint,
			"no policy that checks reached this device for more than %s", managed.StaleAfter)
	}
	return data, nil
}

// managementAddNeed checks the arguments and that the device is not
// managed. The fetch and the link wait for the handler, after the person
// said yes.
func (s *Server) managementAddNeed(_ context.Context, c Call) (Need, *out.Error) {
	var a api.ManagementArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return Need{}, oe
	}
	plan, oe := s.addPlan(a)
	if oe != nil {
		return Need{}, oe
	}
	if oe := s.refuseWhileManaged("a second `service management add`"); oe != nil {
		return Need{}, oe
	}
	cmd := "sudo zoyya service management add --policy " + shellQuote(string(plan.Place)) +
		" --admin-key FILE,FILE --ownership " + plan.ownership
	if a.Enrol != "" {
		cmd = "sudo zoyya service management add --enrol FILE --ownership " + plan.ownership
	}
	return Need{
		Tier:    tier.TierPerson,
		Command: cmd,
		Text: "hand this device to whoever holds the admin keys " + plainFingerprints(plan.Keys) +
			": zoyyad applies the policy at " + string(plan.Place) + " now and pulls it daily; " +
			"its rules and settings then win over yours, and only a person with admin rights can end it",
		State:   "not managed",
		Plan:    plan,
		Preview: api.ManagementData{Action: "add", Place: string(plan.Place), Ownership: plan.ownership, Keys: fingerprintsOf(plan.Keys), DryRun: true},
	}, nil
}

// addPlan is what one `service management add` links.
type addPlan struct {
	managed.Enrol
	ownership string
}

func (s *Server) addPlan(a api.ManagementArgs) (addPlan, *out.Error) {
	p := addPlan{ownership: a.Ownership}
	switch p.ownership {
	case "":
		p.ownership = managed.OwnershipCompany
	case managed.OwnershipCompany, managed.OwnershipPersonal:
	default:
		return addPlan{}, out.Usage("--ownership is company or personal")
	}
	var err error
	switch {
	case a.Enrol != "" && (a.Policy != "" || len(a.AdminKeys) > 0):
		return addPlan{}, out.Usage("give --enrol, or --policy with --admin-key, not both")
	case a.Enrol != "":
		p.Enrol, err = managed.ParseEnrol([]byte(a.Enrol), s.policyFolder())
	case a.Policy == "" || len(a.AdminKeys) == 0:
		return addPlan{}, out.Usage("give --enrol FILE, or --policy FILE|URL with --admin-key FILE,FILE")
	default:
		p.Place, err = managed.ParsePlace(a.Policy, s.policyFolder())
		if err == nil {
			p.Keys, err = managed.ParseAdminKeys(a.AdminKeys)
		}
	}
	if err != nil {
		return addPlan{}, asOut(err)
	}
	return p, nil
}

// asOut keeps the code of err, or makes it MANAGED_INVALID.
func asOut(err error) *out.Error {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe
	}
	return out.Errf(out.ManagedInvalid, "the held policy stays in force", "%v", err)
}

func fingerprintsOf(ks []managed.PublicKey) []string {
	var f []string
	for _, k := range ks {
		f = append(f, k.Fingerprint())
	}
	return f
}

func plainFingerprints(ks []managed.PublicKey) string {
	f := fingerprintsOf(ks)
	for i := range f {
		f[i] = f[i][:len("sha256:")+16]
	}
	return "(" + plainList(f) + ")"
}

func plainList(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	out := ""
	for i, x := range xs {
		switch {
		case i == 0:
		case i == len(xs)-1:
			out += " and "
		default:
			out += ", "
		}
		out += x
	}
	return out
}

// managementAdd fetches the policy, checks it against the keys, and holds
// it: the device is managed from the answer on. A policy that does not
// check links nothing. The audit row is written before the state.
func (s *Server) managementAdd(ctx context.Context, c Call) (any, *out.Error) {
	plan, ok := c.Plan.(addPlan)
	if !ok {
		return nil, out.Errf(out.ServiceDenied, "run it again", "zoyyad lost the plan of the link")
	}
	data, err := s.fetch(ctx, plan.Place)
	if err != nil {
		return nil, asOut(err)
	}
	d, err := managed.Link(data, plan.Keys)
	if err != nil {
		return nil, asOut(err)
	}
	now := s.now().UTC()
	d = d.WithLink(managed.Linked{Place: plan.Place, Ownership: plan.ownership, At: now, Fetched: now, Good: now,
		Result: "applied version " + strconv.FormatInt(d.Policy().Version, 10)})
	args := []store.Arg{{Name: "place", Value: string(plan.Place)}, {Name: "ownership", Value: plan.ownership},
		{Name: "version", Value: strconv.FormatInt(d.Policy().Version, 10)}}
	// The fingerprints of the pinned keys, one numbered row each: an
	// argument name is given once.
	for i, f := range fingerprintsOf(plan.Keys) {
		args = append(args, store.Arg{Name: "pinned-" + strconv.Itoa(i+1), Value: f})
	}
	// The device key is made on the first link and kept after: a later link
	// signs with the same key.
	if _, _, err := managed.EnsureDeviceKey(s.cfg.Paths.State, s.cfg.Owner); err != nil {
		s.cfg.Log.Error("zoyyad could not make the device key", "error", err)
		return nil, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not make the device key")
	}
	if oe := s.recordService(ctx, c, "service management add", args, "managed"); oe != nil {
		return nil, oe
	}
	if err := managed.Save(s.cfg.Paths.State, s.cfg.Owner, d); err != nil {
		s.cfg.Log.Error("zoyyad could not write the managed state", "error", err)
		return nil, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not write the managed state")
	}
	s.reload(ctx)
	res := s.managementData(d, now)
	res.Action = "add"
	return res, nil
}

// managementRemoveNeed: a person ends management. With every admin key
// lost, this is the only way out, so no policy can lock it in this
// release; the audit keeps the row.
func (s *Server) managementRemoveNeed(_ context.Context, c Call) (Need, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return Need{}, oe
	}
	d, oe := s.heldOrRefuse()
	if oe != nil {
		return Need{}, oe
	}
	if d == nil {
		return Need{}, out.Errf(out.ServiceDenied, "see it with `zoyya service management show`", "this device is not managed")
	}
	return Need{
		Tier:    tier.TierPerson,
		Command: "sudo zoyya service management remove",
		Text: "end the management of this device by " + d.Policy().Admin + ": its rules and settings stop at once, " +
			"and the device no longer pulls a policy",
		State:   "managed version " + strconv.FormatInt(d.Policy().Version, 10),
		Plan:    d,
		Preview: api.ManagementData{Action: "remove", Managed: true, Admin: d.Policy().Admin, DryRun: true},
	}, nil
}

func (s *Server) managementRemove(ctx context.Context, c Call) (any, *out.Error) {
	d, _ := c.Plan.(*managed.Device)
	args := []store.Arg{}
	if d != nil {
		args = append(args, store.Arg{Name: "version", Value: strconv.FormatInt(d.Policy().Version, 10)})
	}
	if oe := s.recordService(ctx, c, "service management remove", args, "not managed"); oe != nil {
		return nil, oe
	}
	if err := managed.Remove(s.cfg.Paths.State, s.cfg.Owner); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.cfg.Log.Error("zoyyad could not remove the managed state", "error", err)
		return nil, out.Errf(out.ServiceDenied, "read the log with `zoyya service read`", "zoyyad could not remove the managed state")
	}
	s.reload(ctx)
	return api.ManagementData{Action: "remove", Managed: false}, nil
}

// managementUpdateNeed: a pull now, change tier: only a newer policy that
// the pinned keys signed is applied.
func (s *Server) managementUpdateNeed(_ context.Context, c Call) (Need, *out.Error) {
	if oe := decodeArgs(c.Request.Args, &struct{}{}); oe != nil {
		return Need{}, oe
	}
	d, oe := s.heldOrRefuse()
	if oe != nil {
		return Need{}, oe
	}
	if d == nil {
		return Need{}, out.Errf(out.ServiceDenied, "link it with `sudo zoyya service management add`", "this device is not managed")
	}
	return Need{
		Tier: tier.TierChange, Command: "sudo zoyya service management update",
		Text:    "fetch the policy at " + string(d.Linked().Place) + " and apply it when it is newer and signed",
		State:   "managed version " + strconv.FormatInt(d.Policy().Version, 10),
		Preview: api.ManagementData{Action: "update", Managed: true, Place: string(d.Linked().Place), DryRun: true},
	}, nil
}

func (s *Server) managementUpdate(ctx context.Context, _ Call) (any, *out.Error) {
	d, changed, err := s.pull(ctx)
	if err != nil {
		return nil, asOut(err)
	}
	res := s.managementData(d, s.now())
	res.Action, res.Changed = "update", changed
	return res, nil
}

// Pull fetches the policy of a managed device and applies it when it is
// newer and signed by the pinned keys; it is what zoyyad runs daily. The
// fetch is recorded in the state whatever happens; on every error the held
// policy stays in force. A device that is not managed is left alone.
func (s *Server) Pull(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, _, err := s.pull(ctx)
	return err
}

// errNotManaged: Pull on a device that is not managed.
var errNotManaged = errors.New("this device is not managed")

// pull is Pull under writeMu.
func (s *Server) pull(ctx context.Context) (*managed.Device, bool, error) {
	d, err := s.held()
	if err != nil {
		return nil, false, err
	}
	if d == nil {
		return nil, false, errNotManaged
	}
	next, changed, perr := managed.Pull(ctx, d, s.fetch, s.now())
	if err := managed.Save(s.cfg.Paths.State, s.cfg.Owner, next); err != nil {
		return nil, false, errors.Join(perr, err)
	}
	if changed {
		s.reload(ctx)
	}
	return next, changed, perr
}

// NextPull is when the managed device should pull next: PullEvery after the
// last fetch. ok is false when the device is not managed or has no place.
func (s *Server) NextPull() (time.Time, bool) {
	d, err := s.held()
	if err != nil || d == nil || d.Linked().Place == "" {
		return time.Time{}, false
	}
	last := d.Linked().Fetched
	if last.IsZero() {
		last = d.Linked().At
	}
	return last.Add(managed.PullEvery), true
}

// RunPulls pulls the policy of a managed device every PullEvery, until ctx
// ends. Nothing is fetched until `service management add` linked a place:
// an unmanaged device makes no call. It looks again every check interval,
// so a link made meanwhile is pulled on time.
func (s *Server) RunPulls(ctx context.Context, check time.Duration) {
	if check <= 0 {
		check = time.Hour
	}
	t := time.NewTicker(check)
	defer t.Stop()
	for {
		if next, ok := s.NextPull(); ok && !s.now().Before(next) {
			if err := s.Pull(ctx); err != nil && !errors.Is(err, errNotManaged) {
				s.cfg.Log.Warn("the daily pull of the managed policy kept the held one", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
