package daemon

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// inertCases are a valid value for each key this release does not apply.
var inertCases = map[string]string{
	"ask-scope":        "host",
	"allow-platform":   "on",
	"allow-installed":  "on",
	"allow-dns":        "off",
	"allow-localhost":  "off",
	"allow-simulators": "on",
	"make-rules":       "on",
	"unknown-network":  "ask",
	"dns.resolver":     "dns.example",
	"dns.fallback":     "dns.example",
	"dns.except":       "a.example",
}

// A key nothing reads answers NOT_BUILT with Coming soon, for a person, an
// agent and a dry run, and nothing is written, recorded or asked.
func TestConfigSetOfAKeyThatIsNotBuiltIsRefused(t *testing.T) {
	for key, value := range inertCases {
		f := newFx(t, fxOpts{})
		yes := &fakePerson{yes: true}
		h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
		resp := h.mustCall(setReq(key, value, false))
		wantCode(t, resp, out.NotBuilt)
		if resp.Error.Message != key+": Coming soon" || strings.Contains(resp.Error.Hint, "Coming soon") {
			t.Errorf("%s: %q, hint %q; want Coming soon in the message only", key, resp.Error.Message, resp.Error.Hint)
		}
		if f.read(config.SettingsFile) != "" || len(f.rows()) != 0 || len(yes.calls) != 0 {
			t.Errorf("%s: written, recorded or a person asked", key)
		}
		wantCode(t, h.mustCall(setReq(key, value, true)), out.NotBuilt)
		req := setReq(key, value, false)
		req.DryRun = true
		wantCode(t, h.mustCall(req), out.NotBuilt)
	}
}

// A value the key does not take is still a usage error: the value is checked
// before the key is refused as not built.
func TestConfigSetOfAKeyThatIsNotBuiltChecksTheValueFirst(t *testing.T) {
	h := start(t, newFx(t, fxOpts{}).config(nil), nil)
	wantCode(t, h.mustCall(setReq("allow-platform", "maybe", false)), out.CodeUsage)
}

// The keys that are built still change.
func TestConfigSetOfABuiltKeyStillWorks(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(setReq("agent-read", "off", false))
	if resp.Error != nil {
		t.Fatalf("agent-read off: %+v", resp.Error)
	}
	if !strings.Contains(f.read(config.SettingsFile), "agent-read") {
		t.Error("agent-read was not written")
	}
}

// A hand edit that sets keys nothing reads is kept, and config show, config
// get, status and doctor all say those keys are not in force.
func TestAHandEditOfAKeyThatIsNotBuiltIsKeptAndShownNotInForce(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"ask\"\n", settings: "allow-platform = \"on\"\nagent-read = \"off\"\n"})
	h := start(t, f.config(nil), nil)

	show := decodeData[config.ShowData](t, h.mustCall(request("config show", false)))
	for _, sd := range show.Settings {
		want := sd.Key == "mode" || inertCases[sd.Key] != ""
		if sd.NotInForce != want {
			t.Errorf("config show %s: not in force %v, want %v", sd.Key, sd.NotInForce, want)
		}
		if sd.Key == "allow-platform" && (sd.Value != "on" || !sd.Set) {
			t.Errorf("allow-platform: %+v; want the stored value kept", sd)
		}
	}
	for key, want := range map[string]bool{"allow-platform": true, "mode": true, "agent-read": false, "dns.except": true} {
		get := decodeData[api.ConfigGetData](t, h.mustCall(withArgs("config get", false, `{"key":"`+key+`"}`)))
		if get.NotInForce != want {
			t.Errorf("config get %s: not in force %v, want %v", key, get.NotInForce, want)
		}
	}

	sd := decodeData[api.StatusData](t, h.mustCall(request("status", false)))
	if !slices.Equal(sd.NotInForce, []string{"mode", "allow-platform"}) || sd.Mode != "silent-allow" {
		t.Errorf("status: not in force %v, mode %q", sd.NotInForce, sd.Mode)
	}

	doc := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	c := checkOf(t, doc, "settings in force")
	if c.Status != api.CheckNotInstalled || !strings.Contains(c.Message, "mode, allow-platform") ||
		!strings.Contains(c.Message, config.NotInForceText) {
		t.Errorf("doctor: %+v", c)
	}
}

// With nothing set that is not built, status names nothing and doctor passes.
func TestNothingNotInForceWhenNoFileSetsSuchAKey(t *testing.T) {
	h := start(t, newFx(t, fxOpts{settings: "agent-read = \"off\"\n"}).config(nil), nil)
	if sd := decodeData[api.StatusData](t, h.mustCall(request("status", false))); len(sd.NotInForce) != 0 {
		t.Errorf("status: %v", sd.NotInForce)
	}
	doc := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	if c := checkOf(t, doc, "settings in force"); c.Status != api.CheckOK {
		t.Errorf("doctor: %+v", c)
	}
}
