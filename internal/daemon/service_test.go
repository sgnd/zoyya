//go:build linux || darwin

package daemon

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

// stopper counts the calls of Config.Stop.
type stopper struct{ n atomic.Int32 }

func (s *stopper) stop() { s.n.Add(1) }

// service stop is person tier: an agent, an unknown caller and a person
// with no person check all get NEEDS_PERSON, and zoyyad runs on with no row
// written.
func TestServiceStopNeedsAPerson(t *testing.T) {
	for name, c := range map[string]struct {
		agent  bool
		config func(*Config)
	}{
		"an agent":             {true, func(c *Config) { c.Person = &fakePerson{yes: true} }},
		"an unknown caller":    {false, func(c *Config) { c.Ancestors = lookUnfinished; c.Person = &fakePerson{yes: true} }},
		"no person check":      {false, nil},
		"a person who says no": {false, func(c *Config) { c.Person = &fakePerson{} }},
	} {
		t.Run(name, func(t *testing.T) {
			f, s := newFx(t, fxOpts{}), &stopper{}
			h := start(t, f.config(func(cfg *Config) {
				cfg.Stop = s.stop
				if c.config != nil {
					c.config(cfg)
				}
			}), nil)
			resp := h.mustCall(request("service stop", c.agent))
			wantCode(t, resp, out.NeedsPerson)
			if !strings.Contains(resp.Error.Hint, "sudo zoyya service stop") {
				t.Fatalf("hint %q", resp.Error.Hint)
			}
			if s.n.Load() != 0 {
				t.Fatalf("stopped %d times", s.n.Load())
			}
			wantRefusals(t, f.rows(), 1, "")
		})
	}
}

// A stop a person confirmed is recorded first, then zoyyad stops itself.
func TestServiceStopConfirmedIsRecordedThenStops(t *testing.T) {
	f, s, yes := newFx(t, fxOpts{}), &stopper{}, &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) { c.Stop, c.Person = s.stop, yes }), nil)
	d := decodeData[api.ServiceData](t, h.mustCall(request("service stop", false)))
	if d.Action != "stop" || s.n.Load() != 1 {
		t.Fatalf("answer %+v, stopped %d times", d, s.n.Load())
	}
	if len(yes.calls) != 1 || !strings.Contains(yes.calls[0].Text, "stop zoyyad") {
		t.Fatalf("challenges %+v", yes.calls)
	}
	rows := changeRows(f.rows())
	if len(rows) != 2 || rows[0].Command != "service stop" || rows[0].Who != store.WhoPerson || rows[1].StateAfter != "stopping" {
		t.Fatalf("rows %+v", rows)
	}
}

// The person who confirms a stop learns that a strict mode stays closed
// while zoyyad is stopped, and the commands that open the network again.
func TestServiceStopTextSaysAStrictModeStaysClosed(t *testing.T) {
	f, s, yes := newFx(t, fxOpts{}), &stopper{}, &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) { c.Stop, c.Person = s.stop, yes }), nil)
	h.mustCall(request("service stop", false))
	if len(yes.calls) != 1 {
		t.Fatalf("challenges %+v", yes.calls)
	}
	text := yes.calls[0].Text
	for _, want := range []string{"silent-deny", "block-all", "stays closed", "DNS and localhost",
		"sudo zoyya service start", "sudo zoyya service uninstall"} {
		if !strings.Contains(text, want) {
			t.Errorf("stop text %q lacks %q", text, want)
		}
	}
}

// A stop that cannot be recorded does not happen.
func TestServiceStopWithoutALogDoesNotStop(t *testing.T) {
	f, s := newFx(t, fxOpts{noLog: true}), &stopper{}
	h := start(t, f.config(func(c *Config) { c.Stop, c.Person = s.stop, &fakePerson{yes: true} }), nil)
	wantCode(t, h.mustCall(request("service stop", false)), out.LogFailed)
	if s.n.Load() != 0 {
		t.Fatal("zoyyad stopped with no row of it")
	}
}

func TestServiceStopDryRunSaysWhatItNeeds(t *testing.T) {
	f, s := newFx(t, fxOpts{}), &stopper{}
	h := start(t, f.config(func(c *Config) { c.Stop = s.stop; c.PeerOf = asUID(1000) }), nil)
	req := request("service stop", false)
	req.DryRun = true
	resp := h.mustCall(req)
	wantCode(t, resp, "")
	if s.n.Load() != 0 || len(f.rows()) != 0 {
		t.Fatal("a dry run stopped zoyyad or wrote a row")
	}
	if strings.Join(resp.Meta.WouldNeed, ";") != "admin rights;a person's yes at the person check" {
		t.Fatalf("would need %q", resp.Meta.WouldNeed)
	}
}

// With no way to stop, service stop is not served.
func TestServiceStopIsNotServedWithoutAStop(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	wantCode(t, h.mustCall(request("service stop", false)), out.NotBuilt)
}

func TestServiceUninstallConfirmedIsRecordedWithKeepData(t *testing.T) {
	for _, keep := range []bool{false, true} {
		f, yes := newFx(t, fxOpts{}), &fakePerson{yes: true}
		h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
		args := `{"keep_data":false}`
		if keep {
			args = `{"keep_data":true}`
		}
		d := decodeData[api.ServiceData](t, h.mustCall(withArgs("service uninstall", false, args)))
		if d.Action != "uninstall" || d.KeepData != keep {
			t.Fatalf("answer %+v", d)
		}
		text := yes.calls[0].Text
		if keep != strings.Contains(text, "stay") || keep == strings.Contains(text, "delete") {
			t.Fatalf("keep %v: the person was shown %q", keep, text)
		}
		rows := changeRows(f.rows())
		if len(rows) != 2 || rows[0].Command != "service uninstall" || !strings.Contains(string(rows[0].Args), "keep-data") {
			t.Fatalf("rows %+v", rows)
		}
	}
}

func TestServiceUninstallByAnAgentIsNeedsPerson(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	resp := h.mustCall(withArgs("service uninstall", true, `{"keep_data":true}`))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "sudo zoyya service uninstall --keep-data") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	wantRefusals(t, f.rows(), 1, store.WhoAgent)
}

func TestServiceUninstallRefusesArgumentsItDoesNotKnow(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
	wantCode(t, h.mustCall(withArgs("service uninstall", false, `{"keep_data":true,"path":"/"}`)), out.CodeUsage)
}
