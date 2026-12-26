//go:build linux || darwin

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// programHost is a fake host: bin holds curl and python3.12, with python3 a
// link to it, and the bare names resolve through bin alone.
func programHost(t *testing.T) (bin string, look func(string) string) {
	t.Helper()
	bin, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"curl", "python3.12"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "notes"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("python3.12", filepath.Join(bin, "python3")); err != nil {
		t.Fatal(err)
	}
	return bin, func(v string) string { return programPathIn([]string{"/nowhere", bin}, v) }
}

// The path the sensor sees: a name is found on the PATH given, a link is
// followed to its file, and what is not an executable file is not found.
func TestProgramPathIn(t *testing.T) {
	bin, look := programHost(t)
	for _, c := range []struct{ in, want string }{
		{"curl", filepath.Join(bin, "curl")},
		{"python3", filepath.Join(bin, "python3.12")},
		{filepath.Join(bin, "python3"), filepath.Join(bin, "python3.12")},
		{filepath.Join(bin, "curl"), filepath.Join(bin, "curl")},
		{"notes", ""},
		{"wget", ""},
		{"/nowhere/wget", ""},
	} {
		if got := look(c.in); got != c.want {
			t.Errorf("programPathIn(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// On Linux a rule that names a program without its path matches nothing,
// so rule create refuses it, naming the full path to give. Before the fix
// the rule was written and blocked nothing.
func TestRuleCreateRefusesABareProgramName(t *testing.T) {
	bin, look := programHost(t)
	f := newFx(t, fxOpts{rules: twoRules})
	h := start(t, f.config(func(c *Config) { c.ProgramPath = look }), nil)
	for _, c := range []struct {
		fields map[string]string
		hint   string
	}{
		{map[string]string{"program": "curl", "action": "deny"}, "--program " + filepath.Join(bin, "curl")},
		{map[string]string{"program": "python3", "action": "deny"}, "--program " + filepath.Join(bin, "python3.12")},
		{map[string]string{"program": filepath.Join(bin, "python3"), "action": "deny"}, "--program " + filepath.Join(bin, "python3.12")},
		{map[string]string{"program": "wget", "action": "deny"}, "full path"},
		{map[string]string{"program": filepath.Join(bin, "curl"), "via": "python3", "action": "deny"}, "--via " + filepath.Join(bin, "python3.12")},
	} {
		resp := h.mustCall(createReq(false, c.fields))
		wantCode(t, resp, out.CodeUsage)
		if !strings.Contains(resp.Error.Hint, c.hint) {
			t.Errorf("%v: hint %q, want it to name %q", c.fields, resp.Error.Hint, c.hint)
		}
	}
	if got := f.read("rules.toml"); got != twoRules {
		t.Fatalf("rules.toml changed: %q", got)
	}
	wantCode(t, h.mustCall(createReq(false, map[string]string{"program": filepath.Join(bin, "curl"), "via": "kernel", "action": "deny"})), "")
	// The full path, the program kernel and a path not on this host pass.
	for _, p := range []string{filepath.Join(bin, "curl"), "kernel", "/opt/later/tool"} {
		wantCode(t, h.mustCall(createReq(false, map[string]string{"program": p, "action": "deny"})), "")
	}
}

// An edit is refused only for the program it sets, so a note can still be
// put on a rule stored before the check.
func TestRuleEditChecksOnlyTheProgramItSets(t *testing.T) {
	_, look := programHost(t)
	f := newFx(t, fxOpts{rules: "[[rule]]\nprogram = \"curl\"\naction = \"deny\"\n"})
	h := start(t, f.config(func(c *Config) { c.ProgramPath = look }), nil)
	wantCode(t, h.mustCall(editReq(false, "1", map[string]string{"note": "old"})), "")
	wantCode(t, h.mustCall(editReq(false, "1", map[string]string{"program": "curl"})), out.CodeUsage)
}

// doctor fails a line naming each rule stored with a program name and no
// path, which matches no program, and passes it when there is none.
func TestDoctorNamesARuleWithABareProgram(t *testing.T) {
	_, look := programHost(t)
	f := newFx(t, fxOpts{rules: twoRules + "\n[[rule]]\nprogram = \"curl\"\naction = \"deny\"\n\n[[rule]]\nprogram = \"kernel\"\naction = \"deny\"\n"})
	h := start(t, f.config(func(c *Config) { c.ProgramPath = look }), nil)
	c := doctorCheck(t, h, "rules by program")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, `rule 3 names the program "curl"`) || strings.Contains(c.Message, "kernel") || c.Fix == "" {
		t.Fatalf("check %+v", c)
	}

	f = newFx(t, fxOpts{rules: twoRules})
	h = start(t, f.config(func(c *Config) { c.ProgramPath = look }), nil)
	if c := doctorCheck(t, h, "rules by program"); c.Status != api.CheckOK {
		t.Fatalf("check %+v", c)
	}
}

func doctorCheck(t *testing.T, h *harness, name string) api.Check {
	t.Helper()
	d := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	for _, c := range d.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q line in %+v", name, d.Checks)
	return api.Check{}
}
