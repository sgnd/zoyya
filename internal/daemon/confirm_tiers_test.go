//go:build linux || darwin

package daemon

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/tier"
)

// confirmRules holds a protected allow rule (1), a plain deny rule (2) and
// four plain allow rules (3-6).
var confirmRules = "[[rule]]\nid = \"allow-kept\"\nhost = \"kept.example\"\naction = \"allow\"\nprotected = true\n\n" +
	"[[rule]]\nid = \"deny-curl\"\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n" +
	strings.Repeat("\n[[rule]]\nhost = \"a.example\"\naction = \"allow\"\n", 4)

// confirmCase is one confirm tier, reached with a real command where one
// exists.
type confirmCase struct {
	tier string
	req  func(agent bool) api.Request
}

var confirmCases = []confirmCase{
	{"protected", func(a bool) api.Request { return editReq(a, "1", map[string]string{"note": "x"}) }},
	{"protected mark", func(a bool) api.Request { return editReq(a, "1", map[string]string{"protected": "false"}) }},
	{"protected remove", func(a bool) api.Request { return removeReq(a, "1") }},
	{"dangerous", func(a bool) api.Request { return removeReq(a, "3", "4", "5", "6") }},
	{"person", func(a bool) api.Request { return editReq(a, "3", map[string]string{"host": "b.example"}) }},
}

func withFlags(req api.Request) api.Request {
	req.Approve = api.Approve{Yes: true, AllowDangerous: true}
	return req
}

// An agent caller with every approval flag set gets NEEDS_PERSON at every
// confirm tier, changes nothing, and its hint sends it to its person, never
// to a flag.
func TestAnAgentCallerNeedsAPersonForEveryConfirmTier(t *testing.T) {
	for _, c := range confirmCases {
		t.Run(c.tier, func(t *testing.T) {
			f := newFx(t, fxOpts{rules: confirmRules})
			h := start(t, f.config(nil), nil)
			before := f.read(config.RulesFile)
			resp := h.mustCall(withFlags(c.req(true)))
			wantCode(t, resp, out.NeedsPerson)
			if f.read(config.RulesFile) != before {
				t.Fatal("a refused change wrote rules.toml")
			}
			if hint := resp.Error.Hint; strings.Contains(hint, "run it again with") || !strings.Contains(hint, "ask the person") {
				t.Fatalf("hint %q", hint)
			}
		})
	}
}

// noTerminal is the person check for a caller with no terminal and no
// person to answer: the check cannot run.
type noTerminal struct {
	described
	calls int
}

func (p *noTerminal) Confirm(context.Context, presence.Challenge) (presence.Kind, error) {
	p.calls++
	return presence.None, fmt.Errorf("%w: no terminal", presence.ErrNoCheck)
}

// A caller with no agent mark and no terminal, with every approval flag
// set, gets NEEDS_PERSON at every confirm tier once the person check cannot
// run, changes nothing, and its hint names the person's command and the
// way a script makes a planned change.
func TestANoTerminalCallerNeedsThePersonCheckForEveryConfirmTier(t *testing.T) {
	for _, c := range confirmCases {
		t.Run(c.tier, func(t *testing.T) {
			f := newFx(t, fxOpts{rules: confirmRules})
			check := &noTerminal{}
			h := start(t, f.config(func(cfg *Config) { cfg.Person = check }), nil)
			before := f.read(config.RulesFile)
			resp := h.mustCall(withFlags(c.req(false)))
			wantCode(t, resp, out.NeedsPerson)
			if check.calls != 1 {
				t.Fatalf("person check ran %d times; want 1", check.calls)
			}
			if f.read(config.RulesFile) != before {
				t.Fatal("a refused change wrote rules.toml")
			}
			// The planned-change way is named only for a change that names a flag.
			if (c.tier != "person") != strings.Contains(resp.Error.Hint, "editing rules.toml as root") {
				t.Fatalf("hint %q", resp.Error.Hint)
			}
		})
	}
}

// A person at a terminal passes the person check: with the flag the change
// runs; without it the flag's code comes first and nobody is asked.
func TestAPersonAtTheTerminalKeepsTheFlag(t *testing.T) {
	for _, c := range confirmCases {
		t.Run(c.tier, func(t *testing.T) {
			f := newFx(t, fxOpts{rules: confirmRules})
			check := &fakePerson{yes: true}
			h := start(t, f.config(func(cfg *Config) { cfg.Person = check }), nil)
			if c.tier != "person" {
				resp := h.mustCall(c.req(false))
				if resp.Error == nil || (resp.Error.Code != string(out.ProtectedTarget) && resp.Error.Code != string(out.ConfirmRequired)) {
					t.Fatalf("without the flag: %+v", resp.Error)
				}
				if len(check.calls) != 0 {
					t.Fatal("a person was asked for a change that lacked its flag")
				}
			}
			wantCode(t, h.mustCall(withFlags(c.req(false))), "")
			if len(check.calls) != 1 {
				t.Fatalf("person check ran %d times; want 1", len(check.calls))
			}
		})
	}
}

// The safety tier has no check yet: an agent with every flag, and a person,
// both get TIER_MISSING, and the change does not run.
func TestTheSafetyTierStaysMissingWithEveryFlag(t *testing.T) {
	for _, agent := range []bool{true, false} {
		cfg := Config{Ancestors: noAgent, PeerOf: asUID(0), Person: &fakePerson{yes: true}}
		ran := false
		h := start(t, cfg, func(s *Server) {
			ev := func(context.Context, Call) (Need, *out.Error) {
				return Need{Tier: tier.TierSafety, Yes: tier.TierSafety, State: "x"}, nil
			}
			apply := func(context.Context, Call) (any, *out.Error) { ran = true; return nil, nil }
			if err := s.HandleChange("update", ev, apply); err != nil {
				t.Fatal(err)
			}
		})
		resp := h.mustCall(withFlags(request("update", agent)))
		wantCode(t, resp, out.TierMissing)
		if strings.Contains(resp.Error.Hint, plannedChange) {
			t.Fatalf("agent=%v: a refusal that asks no approval names the planned change: %q", agent, resp.Error.Hint)
		}
		if ran {
			t.Fatalf("agent=%v: the change ran", agent)
		}
	}
}

// A dry run by an agent says the real run needs the person, never a flag.
func TestAnAgentDryRunOfAConfirmTierNamesThePerson(t *testing.T) {
	for _, c := range confirmCases {
		t.Run(c.tier, func(t *testing.T) {
			f := newFx(t, fxOpts{rules: confirmRules})
			h := start(t, f.config(nil), nil)
			req := c.req(true)
			req.DryRun = true
			resp := h.mustCall(req)
			wantCode(t, resp, "")
			got := strings.Join(resp.Meta.WouldNeed, "; ")
			if !strings.Contains(got, "a person's yes at the person check") || strings.Contains(got, "--yes") {
				t.Fatalf("would_need %q", got)
			}
		})
	}
}

// A person-tier change of a protected rule by an agent names the command
// the person runs with the flag it needs.
func TestAnAgentIsToldTheFlagThePersonNeeds(t *testing.T) {
	f := newFx(t, fxOpts{rules: confirmRules})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(editReq(true, "1", map[string]string{"host": "b.example"}))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "`sudo zoyya rule edit allow-kept --host b.example --yes`") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
}

// A dry run by a caller that may be a person names the person check and the
// flag.
func TestADryRunOfAConfirmTierNamesThePersonAndTheFlag(t *testing.T) {
	f := newFx(t, fxOpts{rules: confirmRules})
	h := start(t, f.config(nil), nil)
	req := removeReq(false, "3", "4", "5", "6")
	req.DryRun = true
	got := strings.Join(h.mustCall(req).Meta.WouldNeed, "; ")
	if !strings.Contains(got, "a person's yes at the person check") || !strings.Contains(got, "--yes") {
		t.Fatalf("would_need %q", got)
	}
}

// A caller without admin rights that gives the flag of a protected rule is
// told to use sudo, and nothing more: the planned change is for root.
func TestAUserWithTheFlagIsToldOnlyToUseSudo(t *testing.T) {
	f := newFx(t, fxOpts{rules: confirmRules})
	h := start(t, f.config(func(c *Config) { c.PeerOf = asUID(me() + 1000) }), nil)
	resp := h.mustCall(withFlags(editReq(false, "1", map[string]string{"note": "x"})))
	wantCode(t, resp, out.AdminRequired)
	if resp.Error.Hint != "run it again with sudo" {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
}
