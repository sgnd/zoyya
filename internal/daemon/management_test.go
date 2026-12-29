//go:build linux || darwin

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/managed/fetch"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// adminKeys are the two admin keys of a test: the main and the backup.
type adminKeys struct{ main, backup *managed.PrivateKey }

func newAdmin(t *testing.T) adminKeys {
	t.Helper()
	var ks [2]*managed.PrivateKey
	for i := range ks {
		k, err := managed.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		ks[i] = k
	}
	return adminKeys{ks[0], ks[1]}
}

func (a adminKeys) pub() []string {
	return []string{a.main.Public().String(), a.backup.Public().String()}
}

// policyAt is a signed policy of version v, issued an hour before now plus
// v minutes, with a managed deny rule.
func policyAt(v int, k *managed.PrivateKey) []byte {
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour + time.Duration(v)*time.Minute)
	body := fmt.Sprintf("id = \"p%d\"\nversion = %d\nissued-at = %q\nadmin = \"Example IT\"\n"+
		"[rules]\n[[rules.rule]]\nhost = \"bad.example\"\naction = \"deny\"\n", v, v, at.Format(time.RFC3339))
	return managed.Sign([]byte(body), k)
}

// putPolicy writes data as the policy file in the machine's policy folder.
func (f *fx) putPolicy(data []byte) string {
	f.t.Helper()
	dir := filepath.Join(f.paths.Dir, managed.Folder)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	p := filepath.Join(dir, "policy")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func mgmtReq(command string, args any, agent bool) api.Request {
	req := request(command, agent)
	if args != nil {
		b, _ := json.Marshal(args)
		req.Args = b
	}
	return req
}

// clockSkew is the skew of the server clock of linkedFx. Tests that use
// it do not run in parallel.
var clockSkew skew

// skew moves the server clock of linkedFx ahead of the real one.
type skew struct{ d atomic.Int64 }

func (k *skew) set(d time.Duration) { k.d.Store(int64(d)) }

// linkedFx is a managed device: a fixture, a server with a person who says
// yes and a clock the test moves (clockSkew), and the admin keys.
func linkedFx(t *testing.T, extra func(*Config)) (*fx, *harness, adminKeys) {
	t.Helper()
	f, admin := newFx(t, fxOpts{managedState: true}), newAdmin(t)
	place := f.putPolicy(policyAt(1, admin.main))
	h := start(t, f.config(func(c *Config) {
		c.Person = &fakePerson{yes: true}
		c.Stop = func() {}
		if extra != nil {
			extra(c)
		}
	}), func(s *Server) {
		s.clock = func() time.Time { return time.Now().Add(time.Duration(clockSkew.d.Load())) }
	})
	clockSkew.set(0)
	d := decodeData[api.ManagementData](t, h.mustCall(mgmtReq("service management add",
		api.ManagementArgs{Policy: place, AdminKeys: admin.pub()}, false)))
	if !d.Managed || d.Version != 1 || d.Admin != "Example IT" || d.Ownership != managed.OwnershipCompany || len(d.Keys) != 2 {
		t.Fatalf("add: %+v", d)
	}
	return f, h, admin
}

func TestManagementAddLinksTheDevice(t *testing.T) {
	f, h, admin := linkedFx(t, nil)
	if _, err := managed.Load(f.paths.State, me()); err != nil {
		t.Fatalf("no managed state: %v", err)
	}
	rows := changeRows(f.rows())
	if len(rows) != 2 || rows[0].Command != "service management add" || rows[1].StateAfter != "managed" {
		t.Fatalf("rows %+v", rows)
	}
	// The pinned keys are numbered from 1, in the order given.
	for _, want := range []string{
		`"pinned-1":"` + admin.main.Public().Fingerprint() + `"`,
		`"pinned-2":"` + admin.backup.Public().Fingerprint() + `"`,
	} {
		if !strings.Contains(string(rows[0].Args), want) {
			t.Fatalf("args %s, want %s", rows[0].Args, want)
		}
	}
	s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", true)))
	if !s.Managed || s.Version != 1 || s.Stale || s.Expired || s.Result != "applied version 1" || s.NextPull == "" {
		t.Fatalf("status %+v", s)
	}
}

func TestManagementAddNeedsAPerson(t *testing.T) {
	for name, agent := range map[string]bool{"an agent": true, "no person check": false} {
		t.Run(name, func(t *testing.T) {
			f, admin := newFx(t, fxOpts{}), newAdmin(t)
			place := f.putPolicy(policyAt(1, admin.main))
			h := start(t, f.config(func(c *Config) {
				if agent {
					c.Person = &fakePerson{yes: true}
				}
			}), nil)
			wantCode(t, h.mustCall(mgmtReq("service management add",
				api.ManagementArgs{Policy: place, AdminKeys: admin.pub()}, agent)), out.NeedsPerson)
			if _, err := managed.Load(f.paths.State, me()); err == nil {
				t.Fatal("linked without a person")
			}
		})
	}
}

// Without a person check, the hint names the command to run as root: the
// policy and key form, or the enrol form, as given.
func TestManagementAddNamesTheCommand(t *testing.T) {
	f, admin := newFx(t, fxOpts{}), newAdmin(t)
	place := f.putPolicy(policyAt(1, admin.main))
	enrol := fmt.Sprintf("zoyya-enrol = 1\npolicy = %q\nadmin-keys = [%q, %q]\n", place, admin.pub()[0], admin.pub()[1])
	h := start(t, f.config(nil), nil)
	for _, c := range []struct {
		name      string
		args      api.ManagementArgs
		want, not string
	}{
		{"policy and keys", api.ManagementArgs{Policy: place, AdminKeys: admin.pub()},
			"sudo zoyya service management add --policy " + place + " --admin-key FILE,FILE --ownership company", "--enrol"},
		{"enrol", api.ManagementArgs{Enrol: enrol},
			"sudo zoyya service management add --enrol FILE --ownership company", "--admin-key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := h.mustCall(mgmtReq("service management add", c.args, false))
			wantCode(t, resp, out.NeedsPerson)
			if !strings.Contains(resp.Error.Hint, c.want) || strings.Contains(resp.Error.Hint, c.not) {
				t.Fatalf("hint %q, want %q", resp.Error.Hint, c.want)
			}
		})
	}
}

func TestManagementAddRefuses(t *testing.T) {
	f, admin := newFx(t, fxOpts{}), newAdmin(t)
	place := f.putPolicy(policyAt(1, admin.main))
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	for name, c := range map[string]struct {
		args api.ManagementArgs
		code out.Code
	}{
		"a private key":          {api.ManagementArgs{Policy: place, AdminKeys: []string{admin.main.Public().String(), admin.backup.Marshal()}}, out.ManagedInvalid},
		"one key":                {api.ManagementArgs{Policy: place, AdminKeys: admin.pub()[:1]}, out.ManagedInvalid},
		"an http URL":            {api.ManagementArgs{Policy: "http://example.com/p", AdminKeys: admin.pub()}, out.CodeUsage},
		"a file outside":         {api.ManagementArgs{Policy: "/tmp/policy", AdminKeys: admin.pub()}, out.CodeUsage},
		"enrol and policy":       {api.ManagementArgs{Enrol: "x", Policy: place, AdminKeys: admin.pub()}, out.CodeUsage},
		"no place":               {api.ManagementArgs{AdminKeys: admin.pub()}, out.CodeUsage},
		"an unknown ownership":   {api.ManagementArgs{Policy: place, AdminKeys: admin.pub(), Ownership: "school"}, out.CodeUsage},
		"keys that did not sign": {api.ManagementArgs{Policy: place, AdminKeys: newAdmin(t).pub()}, out.ManagedInvalid},
		"a missing policy file":  {api.ManagementArgs{Policy: filepath.Join(filepath.Dir(place), "none"), AdminKeys: admin.pub()}, out.ManagedUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			resp := h.mustCall(mgmtReq("service management add", c.args, false))
			wantCode(t, resp, c.code)
			if strings.Contains(resp.Error.Message, admin.backup.Marshal()) {
				t.Fatal("the answer repeats a private key")
			}
			if _, err := managed.Load(f.paths.State, me()); err == nil {
				t.Fatal("linked")
			}
		})
	}
}

func TestManagementAddByEnrolFile(t *testing.T) {
	f, admin := newFx(t, fxOpts{}), newAdmin(t)
	place := f.putPolicy(policyAt(1, admin.main))
	enrol := fmt.Sprintf("zoyya-enrol = 1\npolicy = %q\nadmin-keys = [%q, %q]\n", place, admin.pub()[0], admin.pub()[1])
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	d := decodeData[api.ManagementData](t, h.mustCall(mgmtReq("service management add",
		api.ManagementArgs{Enrol: enrol, Ownership: managed.OwnershipPersonal}, false)))
	if !d.Managed || d.Place != place || d.Ownership != managed.OwnershipPersonal {
		t.Fatalf("%+v", d)
	}
}

// On a managed device nothing that drops or replaces management passes:
// a second add, service stop and service uninstall.
func TestManagedDeviceRefusesWhatDropsManagement(t *testing.T) {
	f, h, admin := linkedFx(t, nil)
	place := f.putPolicy(policyAt(5, admin.main))
	for _, req := range []api.Request{
		mgmtReq("service management add", api.ManagementArgs{Policy: place, AdminKeys: newAdmin(t).pub()}, false),
		request("service stop", false),
		request("service uninstall", false),
	} {
		resp := h.mustCall(req)
		wantCode(t, resp, out.ManagedLocked)
		if !strings.Contains(resp.Error.Hint, "Example IT") {
			t.Fatalf("%s: hint %q", req.Command, resp.Error.Hint)
		}
	}
	// The managed rule is in force, and a local change to it is refused.
	if n := len(f.cfg.Current().ManagedRules().Rules); n != 1 {
		t.Fatalf("%d managed rules in force", n)
	}
}

func TestManagementShowPrintsTheHonestLimit(t *testing.T) {
	want := "With a standard user account, the person cannot loosen the company rules. With an admin account, " +
		"the rules are a strong default, not a lock: the person can stop zoyya, and this release does not report that to the company."
	_, h, _ := linkedFx(t, nil)
	d := decodeData[api.ManagementData](t, h.mustCall(request("service management show", true)))
	if d.Limit != want || d.Admin != "Example IT" || d.Rules != 1 || d.Reported == "" || d.Stopped == "" {
		t.Fatalf("show %+v", d)
	}
	f := newFx(t, fxOpts{})
	h2 := start(t, f.config(nil), nil)
	d = decodeData[api.ManagementData](t, h2.mustCall(request("service management show", true)))
	if d.Managed || d.Limit != want || d.Release != releaseLimit(runtime.GOOS) {
		t.Fatalf("show unmanaged %+v", d)
	}
}

// The first link makes the device key; show reads it and never makes one;
// a later link keeps it.
func TestManagementAddMakesTheDeviceKey(t *testing.T) {
	plain := newFx(t, fxOpts{managedState: true})
	h0 := start(t, plain.config(nil), nil)
	if d := decodeData[api.ManagementData](t, h0.mustCall(request("service management show", true))); d.DeviceKey != "" {
		t.Fatalf("unmanaged show has a device key %q", d.DeviceKey)
	}
	if _, err := managed.LoadDeviceKey(plain.paths.State, me()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("show made a device key: %v", err)
	}

	f, h, admin := linkedFx(t, nil)
	k, err := managed.LoadDeviceKey(f.paths.State, me())
	if err != nil {
		t.Fatalf("add made no device key: %v", err)
	}
	d := decodeData[api.ManagementData](t, h.mustCall(request("service management show", true)))
	if d.DeviceKey != k.Public().Fingerprint() || d.DeviceKeyPublic != k.Public().String() {
		t.Fatalf("show device key %q, want %q", d.DeviceKey, k.Public().Fingerprint())
	}
	if s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", true))); s.DeviceKey != d.DeviceKey {
		t.Fatalf("status device key %q", s.DeviceKey)
	}

	decodeData[api.ManagementData](t, h.mustCall(request("service management remove", false)))
	place := f.putPolicy(policyAt(1, admin.main))
	again := decodeData[api.ManagementData](t, h.mustCall(mgmtReq("service management add",
		api.ManagementArgs{Policy: place, AdminKeys: admin.pub()}, false)))
	if again.DeviceKey != d.DeviceKey {
		t.Fatalf("a new link made a new device key: %q, was %q", again.DeviceKey, d.DeviceKey)
	}
}

// The source is down: the held policy stays in force and the status says
// so; once it answers with a newer signed policy, that one applies.
func TestManagementUpdateKeepsTheHeldPolicyWhenTheSourceIsDown(t *testing.T) {
	var down atomic.Bool
	var calls atomic.Int32
	var f *fx
	f, h, admin := linkedFx(t, func(c *Config) {
		c.Fetch = func(ctx context.Context, p managed.Place) ([]byte, error) {
			calls.Add(1)
			if down.Load() {
				return nil, out.Errf(out.ManagedUnreachable, "x", "the policy place did not answer")
			}
			return fetch.Fetcher{Folder: filepath.Dir(string(p)), Owner: me()}.Fetch(ctx, p)
		}
	})
	down.Store(true)
	wantCode(t, h.mustCall(request("service management update", false)), out.ManagedUnreachable)
	s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false)))
	if s.Version != 1 || !strings.Contains(s.Result, "kept the held policy") || s.Fetched == "" {
		t.Fatalf("status after a failed pull %+v", s)
	}
	if n := len(f.cfg.Current().ManagedRules().Rules); n != 1 {
		t.Fatalf("%d managed rules in force while the source is down", n)
	}

	down.Store(false)
	f.putPolicy(policyAt(2, admin.backup))
	d := decodeData[api.ManagementData](t, h.mustCall(request("service management update", false)))
	if !d.Changed || d.Version != 2 {
		t.Fatalf("update %+v", d)
	}
	// A forged file never applies.
	other := newAdmin(t)
	f.putPolicy(policyAt(3, other.main))
	wantCode(t, h.mustCall(request("service management update", false)), out.ManagedInvalid)
	if s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false))); s.Version != 2 {
		t.Fatalf("a forged policy applied: %+v", s)
	}
}

// The policy-max-age shows only when the policy sets one.
func TestManagementStatusShowsTheMaxAge(t *testing.T) {
	f, h, admin := linkedFx(t, nil)
	if s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false))); s.MaxAge != "" {
		t.Fatalf("a policy without a policy-max-age shows %q", s.MaxAge)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-30 * time.Minute)
	body := fmt.Sprintf("id = \"p2\"\nversion = 2\nissued-at = %q\nadmin = \"Example IT\"\npolicy-max-age = \"30d\"\n", at.Format(time.RFC3339))
	f.putPolicy(managed.Sign([]byte(body), admin.main))
	decodeData[api.ManagementData](t, h.mustCall(request("service management update", false)))
	if s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false))); s.MaxAge != "720h0m0s" {
		t.Fatalf("max age %q, want 30 days", s.MaxAge)
	}
}

func TestManagementCheckFailsWhenStale(t *testing.T) {
	_, h, _ := linkedFx(t, nil)
	decodeData[api.ManagementData](t, h.mustCall(request("service management check", true)))
	clockSkew.set(managed.StaleAfter + time.Hour)
	wantCode(t, h.mustCall(request("service management check", true)), out.ManagedUnreachable)
}

func TestManagementRemoveEndsManagement(t *testing.T) {
	f, h, _ := linkedFx(t, nil)
	wantCode(t, h.mustCall(request("service management remove", true)), out.NeedsPerson)
	d := decodeData[api.ManagementData](t, h.mustCall(request("service management remove", false)))
	if d.Managed {
		t.Fatalf("%+v", d)
	}
	rows := changeRows(f.rows())
	if r := rows[len(rows)-2]; r.Command != "service management remove" || string(r.Args) != `{"version":"1"}` {
		t.Fatalf("remove row %s %s", r.Command, r.Args)
	}
	if n := len(f.cfg.Current().ManagedRules().Rules); n != 0 {
		t.Fatalf("%d managed rules in force after remove", n)
	}
	wantCode(t, h.mustCall(request("service management remove", false)), out.ServiceDenied)
	if s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false))); s.Managed {
		t.Fatal("still managed")
	}
}

// An unmanaged device makes no call: the daily pull fetches nothing until
// add linked a place.
func TestPullsFetchNothingOnAnUnmanagedDevice(t *testing.T) {
	var calls atomic.Int32
	f := newFx(t, fxOpts{})
	srv, err := New(f.config(func(c *Config) {
		c.Fetch = func(context.Context, managed.Place) ([]byte, error) { calls.Add(1); return nil, nil }
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.NextPull(); ok {
		t.Fatal("an unmanaged device has a next pull")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	srv.RunPulls(ctx, time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("%d fetches", calls.Load())
	}
}

// A linked device pulls once its day is over, and not before.
func TestPullsRunDaily(t *testing.T) {
	var calls atomic.Int32
	_, h, _ := linkedFx(t, func(c *Config) {
		c.Fetch = func(ctx context.Context, p managed.Place) ([]byte, error) {
			calls.Add(1)
			return fetch.Fetcher{Folder: filepath.Dir(string(p)), Owner: me()}.Fetch(ctx, p)
		}
	})
	start := calls.Load()
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		h.srv.RunPulls(ctx, time.Millisecond)
	}
	run()
	if calls.Load() != start {
		t.Fatal("pulled before the day was over")
	}
	clockSkew.set(managed.PullEvery + time.Minute)
	run()
	if calls.Load() != start+1 {
		t.Fatalf("%d pulls after a day; want 1", calls.Load()-start)
	}
}

// An import on a managed device adds local rules only: an allow for the
// managed deny's host leaves the managed state and the managed rule as
// they were, and the managed deny still comes first.
func TestImportOnAManagedDeviceLeavesManagementAlone(t *testing.T) {
	f, h, _ := linkedFx(t, nil)
	before, err := os.ReadFile(filepath.Join(f.paths.State, managed.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	resp := h.mustCall(importReq(false, imp(map[string]string{"host": "bad.example", "action": "allow"})))
	decodeData[api.ImportData](t, resp)
	after, err := os.ReadFile(filepath.Join(f.paths.State, managed.StateFile))
	if err != nil || string(after) != string(before) {
		t.Fatalf("the import changed the managed state: %v", err)
	}
	m := f.cfg.Current().ManagedRules().Rules
	if len(m) != 1 || m[0].Action != rules.ActionDeny {
		t.Fatalf("managed rules after import %+v", m)
	}
	s := decodeData[api.ManagementData](t, h.mustCall(request("service management status", false)))
	if !s.Managed || s.Version != 1 {
		t.Fatalf("status %+v", s)
	}
}

// A check interval of zero or less is an hour: the loop runs and ends with
// its context.
func TestRunPullsWithoutACheckInterval(t *testing.T) {
	srv, err := New(newFx(t, fxOpts{}).config(nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []time.Duration{0, -time.Second} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		srv.RunPulls(ctx, check)
		cancel()
	}
}

// A daily pull that fails is logged; the held policy stays.
func TestPullsLogAFailedPull(t *testing.T) {
	var log lockedBuffer
	var down atomic.Bool
	_, h, _ := linkedFx(t, func(c *Config) {
		c.Log = log.logger()
		c.Fetch = func(ctx context.Context, p managed.Place) ([]byte, error) {
			if down.Load() {
				return nil, out.Errf(out.ManagedUnreachable, "x", "the policy place did not answer")
			}
			return fetch.Fetcher{Folder: filepath.Dir(string(p)), Owner: me()}.Fetch(ctx, p)
		}
	})
	down.Store(true)
	clockSkew.set(managed.PullEvery + time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	h.srv.RunPulls(ctx, time.Millisecond)
	log.mu.Lock()
	got := log.b.String()
	log.mu.Unlock()
	if !strings.Contains(got, "the daily pull of the managed policy kept the held one") || !strings.Contains(got, "MANAGED_UNREACHABLE") {
		t.Fatalf("log %q", got)
	}
}

func TestPlainList(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c"}, "a, b and c"},
		{[]string{"a", "b", "c", "d"}, "a, b, c and d"},
	} {
		if got := plainList(c.in); got != c.want {
			t.Errorf("plainList(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestReleaseLimitSaysWhatThisReleaseLacks(t *testing.T) {
	noReport := "This release sends no report: while zoyyad is stopped, `zoyya service management check` " +
		"fails with SERVICE_UNREACHABLE (exit 4), and the admin's own checks see that."
	if got := releaseLimit("linux"); got != noReport {
		t.Fatalf("linux: %q", got)
	}
	if got := releaseLimit("darwin"); !strings.HasPrefix(got, noReport+" ") || !strings.Contains(got, "blocks nothing") {
		t.Fatalf("darwin: %q", got)
	}
}
