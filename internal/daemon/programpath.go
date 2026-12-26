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

// notFullPath reports whether v names a program in a way that, on Linux,
// matches no program: anything but an absolute path, kernel or *, and an
// absolute path that ends in a slash.
func notFullPath(v string) bool {
	if v == "" || v == "*" || v == "kernel" {
		return false
	}
	return !strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/")
}

// refuseShape refuses a program or via value that is not a full path. It
// reads only the value, never a file, so it may run before the tier check.
// With no ProgramPath nothing is refused.
func (s *Server) refuseShape(field, v string) *out.Error {
	if s.cfg.ProgramPath == nil || !notFullPath(v) {
		return nil
	}
	name := strings.TrimRight(filepath.Base(v), "/")
	return out.Errf(out.RuleInvalid, "", "--%s %s: a program is known here by its full path, such as /usr/bin/curl, so this matches no program", field, v).
		WithHint(fmt.Sprintf("give the full path of the program to --%s, links followed; `readlink -f \"$(command -v %s)\"` prints it", field, name))
}

// refuseLink refuses a full path that is a link, since a connection shows
// the file the link leads to. It reads the host's files, so it runs only
// after the tier check. A path not on this host is kept: its program may
// come later.
func (s *Server) refuseLink(field, v string) *out.Error {
	if s.cfg.ProgramPath == nil || v == "" || notFullPath(v) || !strings.HasPrefix(v, "/") {
		return nil
	}
	if found := s.cfg.ProgramPath(v); found != "" && found != v {
		return out.Errf(out.RuleInvalid, "", "--%s %s is a link to %s, and a connection shows the program it leads to", field, v, found).
			WithHint(fmt.Sprintf("give the full path: --%s %s", field, found))
	}
	return nil
}

// programField is a program or via value a plan checks before its write.
type programField struct {
	prefix, field, value string
}

// programChecks checks the shape of the program and via of r that fields
// set, and returns them for the link check of the write. prefix leads each
// message, as "rule 2 of the file: " does for an import.
func (s *Server) programChecks(prefix string, fields map[string]string, r rules.Rule) ([]programField, *out.Error) {
	var pf []programField
	for _, f := range []programField{{prefix, "program", r.Program}, {prefix, "via", r.Via}} {
		if _, ok := fields[f.field]; !ok {
			continue
		}
		if oe := s.refuseShape(f.field, f.value); oe != nil {
			oe.Message = prefix + oe.Message
			return nil, oe
		}
		pf = append(pf, f)
	}
	return pf, nil
}

// refuseLinks is the link check of a plan, run by its handler.
func (s *Server) refuseLinks(pf []programField) *out.Error {
	for _, f := range pf {
		if oe := s.refuseLink(f.field, f.value); oe != nil {
			oe.Message = f.prefix + oe.Message
			return oe
		}
	}
	return nil
}

// checkBarePrograms is the doctor line of the rules that name a program
// by anything but its full path: on Linux they match no program, so they
// do nothing.
func (s *Server) checkBarePrograms(snap *config.Snapshot) api.Check {
	const name = "rules by program"
	var bad []string
	local := ""
	for _, set := range []rules.Set{snap.Local(), snap.ManagedRules()} {
		for i, r := range set.Rules {
			for _, v := range []string{r.Program, r.Via} {
				if !notFullPath(v) {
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
		fix += ", as " + local + " does; `readlink -f \"$(command -v <name>)\"` prints it"
	}
	return fail(name, strings.Join(bad, "; ")+" without its full path, so it matches no program: a connection shows the full path", fix)
}
