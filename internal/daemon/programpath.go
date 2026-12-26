package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// securePath is the PATH sudo gives root on a stock system (secure_path).
// A name is looked up here, never on the PATH of zoyyad or of the caller.
var securePath = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

// SecureProgramPath is the path the Linux sensor shows for v: a name found
// on root's secure PATH, or a path, with every link followed, since the
// kernel names the file a link leads to. "": no executable file is there.
func SecureProgramPath(v string) string { return programPathIn(securePath, v) }

func programPathIn(dirs []string, v string) string {
	p := v
	if !strings.Contains(v, "/") {
		p = ""
		for _, d := range dirs {
			if executable(filepath.Join(d, v)) {
				p = filepath.Join(d, v)
				break
			}
		}
		if p == "" {
			return ""
		}
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil || !executable(real) {
		return ""
	}
	return real
}

func executable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// bareProgram reports whether v names a program without a path, which on
// Linux matches no program. kernel and * are the values without a slash
// that do match.
func bareProgram(v string) bool {
	return v != "" && v != "*" && v != "kernel" && !strings.ContainsAny(v, `/\`)
}

// refuseProgram refuses a program or via value that would match no program
// on this system: a name without its path, or a path that is a link, since
// a connection shows the file the link leads to. A path not on this host
// is kept: its program may come later. With no ProgramPath nothing is
// refused.
func (s *Server) refuseProgram(field, v string) *out.Error {
	look := s.cfg.ProgramPath
	if look == nil || v == "" {
		return nil
	}
	found := look(v)
	switch {
	case bareProgram(v):
		e := out.Usage("--%s %s: a program is known here by its full path, so a name alone matches no program", field, v)
		if found == "" {
			return e.WithHint(fmt.Sprintf("no program %q is on root's PATH; give the full path of the program to --%s", v, field))
		}
		return e.WithHint(fmt.Sprintf("give the full path: --%s %s", field, found))
	case found != "" && found != v && !strings.ContainsAny(v, `\`):
		return out.Usage("--%s %s is a link to %s, and a connection shows the program it leads to", field, v, found).
			WithHint(fmt.Sprintf("give the full path: --%s %s", field, found))
	}
	return nil
}

// refuseRulePrograms checks the program and via of r that fields set.
func (s *Server) refuseRulePrograms(fields map[string]string, r rules.Rule) *out.Error {
	if _, ok := fields["program"]; ok {
		if oe := s.refuseProgram("program", r.Program); oe != nil {
			return oe
		}
	}
	if _, ok := fields["via"]; ok {
		return s.refuseProgram("via", r.Via)
	}
	return nil
}

// checkBarePrograms is the doctor line of the rules that name a program
// without its path: on Linux they match no program, so they do nothing.
func (s *Server) checkBarePrograms(snap *config.Snapshot) api.Check {
	const name = "rules by program"
	var bad []string
	local := ""
	for _, set := range []rules.Set{snap.Local(), snap.ManagedRules()} {
		for i, r := range set.Rules {
			for _, v := range []string{r.Program, r.Via} {
				if !bareProgram(v) {
					continue
				}
				which := "rule " + strconv.Itoa(i+1)
				if r.Origin == rules.OriginManaged {
					which = "managed " + which
				} else if local == "" {
					local = fmt.Sprintf("`sudo zoyya rule edit %d --program <full path>`", i+1)
				}
				bad = append(bad, fmt.Sprintf("%s names the program %q", which, v))
			}
		}
	}
	if len(bad) == 0 {
		return pass(name, "every rule names its program by its full path")
	}
	fix := "give each the full path of its program"
	if local != "" {
		fix += ", as " + local + " does; `command -v <name>` prints it"
	}
	return fail(name, strings.Join(bad, "; ")+" without its path, so it matches no program: a connection shows the full path", fix)
}
