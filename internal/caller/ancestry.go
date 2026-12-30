package caller

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Proc is what zoyya can learn about one process above it.
type Proc struct {
	PPID int
	Name string // the program's name, as the system lists it
	// Args is the command line (argv); nil when the system does not let this
	// user read it. A node program's Name is "node": its argv[1] names the
	// harness.
	Args []string
	// Env looks up the process's environment; nil when the system does not
	// let this user read it.
	Env func(string) (string, bool)
}

// ProcTable lists processes by id.
type ProcTable interface {
	Proc(pid int) (Proc, bool)
}

// maxAncestors bounds the walk up the process tree. A longer chain is not
// looked at to its end, so its caller is unknown.
const maxAncestors = 64

// maxArgScan bounds how many entries after argv[0] are read.
const maxArgScan = 8

// agentPrograms are the program names of agent harnesses (the command's base
// name without an extension, in lower case). A node or python harness is
// named by a later entry of its command line, which programAgent reads.
var agentPrograms = map[string]string{
	"claude":       "Claude Code",
	"codex":        "Codex",
	"cursor-agent": "Cursor",
	"gemini":       "Gemini CLI",
	"opencode":     "OpenCode",
	"openhands":    "OpenHands",
	"goose":        "Goose",
	"aider":        "Aider",
	"cline":        "Cline",
	"kiro":         "Kiro",
	"kiro-cli":     "Kiro",
	"kimi":         "Kimi Code",
	"droid":        "Factory",
	"copilot":      "GitHub Copilot",
}

// agentPackages are folder names a harness's script lives in (an npm package
// such as .../claude-code/cli.js); a whole path part must match.
var agentPackages = map[string]string{
	"claude-code":  "Claude Code",
	"gemini-cli":   "Gemini CLI",
	"codex-cli":    "Codex",
	"cursor-agent": "Cursor",
	"opencode-ai":  "OpenCode",
	"kimi-cli":     "Kimi Code",
	"kiro-cli":     "Kiro",
	"copilot":      "GitHub Copilot",
}

// baseAgent is the agent a program name or path names, or "".
func baseAgent(n string) string {
	base := strings.ToLower(filepath.Base(n))
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return agentPrograms[base]
}

// programAgent is the agent a process's name or command line names, or "".
// argv[0] and the process name are matched by base name. Of argv[1:] (the
// first maxArgScan entries) flags are skipped and the first other entry is
// matched by base name and by path part; after -m, the next entry is the
// module and is the one matched.
func programAgent(p Proc) string {
	if a := baseAgent(p.Name); a != "" {
		return a
	}
	if len(p.Args) > 0 {
		if a := baseAgent(p.Args[0]); a != "" {
			return a
		}
	}
	for i := 1; i < len(p.Args) && i <= maxArgScan; i++ {
		arg := p.Args[i]
		if arg == "-m" {
			if i+1 < len(p.Args) {
				return baseAgent(p.Args[i+1])
			}
			return ""
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if a := baseAgent(arg); a != "" {
			return a
		}
		for _, part := range strings.Split(filepath.ToSlash(arg), "/") {
			if a, ok := agentPackages[strings.ToLower(part)]; ok {
				return a
			}
		}
		return ""
	}
	return ""
}

// AncestorAgent looks at the processes above pid (pid included) for an AI
// agent. agent names the one it found. done says the look reached the first
// process of the system (pid 1) without finding one; it is false when the look
// stopped before: more than maxAncestors processes, a process it could not
// read, a parent outside the visible table (id 0), a loop, or no table.
//
// An agent's harness sets its variables in the shell it runs commands in, and
// a program that strips them from its own environment does not change the
// processes above it. Only a process that leaves the tree (it forks and lets
// its parent exit) is out of reach.
func AncestorAgent(t ProcTable, pid int) (agent string, done bool) {
	if t == nil {
		return "", false
	}
	seen := map[int]bool{}
	for read := 0; ; read++ {
		if pid == 1 {
			return "", true
		}
		if read == maxAncestors || pid < 1 || seen[pid] {
			return "", false
		}
		seen[pid] = true
		p, ok := t.Proc(pid)
		if !ok {
			return "", false
		}
		if p.Env != nil {
			if a := AgentName(p.Env); a != "" {
				return a, false
			}
		}
		if a := programAgent(p); a != "" {
			return a, false
		}
		pid = p.PPID
	}
}

// ParentAgent is AncestorAgent for the running program, with the process
// table of this system. The look is not done where the system lists no
// processes.
func ParentAgent() (agent string, done bool) { return AncestorAgent(osProcs(), os.Getpid()) }

// AncestorsOf is AncestorAgent for the process pid, with the process table
// of this system: the look zoyyad makes above each caller.
func AncestorsOf(pid int32) (agent string, done bool) { return AncestorAgent(osProcs(), int(pid)) }

// Processes is the process table of this system, as AncestorsOf reads it:
// nil where the system lists no processes.
func Processes() ProcTable { return osProcs() }

// osProcs is the process table of this system: /proc where there is one,
// the ps program on the other systems that have it, and none on Windows.
func osProcs() ProcTable {
	if runtime.GOOS == "windows" {
		return nil
	}
	if _, err := os.Stat("/proc/self/stat"); err == nil {
		return procFS{root: "/proc"}
	}
	return psTable{}
}

// procFS reads the processes from a /proc folder.
type procFS struct{ root string }

func (f procFS) Proc(pid int) (Proc, bool) {
	dir := filepath.Join(f.root, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Proc{}, false
	}
	ppid, name, ok := parseProcStat(string(stat))
	if !ok {
		return Proc{}, false
	}
	p := Proc{PPID: ppid, Name: name}
	if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Args = splitNUL(b)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil {
		p.Env = envLookup(splitNUL(b))
	}
	return p, true
}

// parseProcStat reads the parent id and the name from /proc/PID/stat
// ("pid (name) state ppid ..."; the name may hold spaces and brackets).
func parseProcStat(s string) (ppid int, name string, ok bool) {
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return 0, "", false
	}
	rest := strings.Fields(s[end+1:])
	if len(rest) < 2 {
		return 0, "", false
	}
	ppid, err := strconv.Atoi(rest[1])
	return ppid, s[open+1 : end], err == nil
}

func splitNUL(b []byte) []string {
	var out []string
	for _, part := range bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0}) {
		if len(part) > 0 {
			out = append(out, string(part))
		}
	}
	return out
}

// envLookup looks keys up in KEY=value lines.
func envLookup(lines []string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		for _, l := range lines {
			if v, ok := strings.CutPrefix(l, k+"="); ok {
				return v, true
			}
		}
		return "", false
	}
}

// psTable reads one process at a time from the ps program (macOS, the BSDs).
// It sees the command line and not the environment of another process.
type psTable struct{}

func (psTable) Proc(pid int) (Proc, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/bin/ps", "-o", "ppid=,args=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return Proc{}, false
	}
	return parsePS(string(b))
}

// parsePS reads the output of `ps -o ppid=,args=`: the parent id, then the
// command line. The command line is split on spaces, so a path with a space in
// it is split too.
func parsePS(s string) (Proc, bool) {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return Proc{}, false
	}
	ppid, err := strconv.Atoi(fields[0])
	if err != nil {
		return Proc{}, false
	}
	args := fields[1:]
	return Proc{PPID: ppid, Name: filepath.Base(args[0]), Args: args}, true
}
