package caller

import (
	"os"
	"path/filepath"
	"testing"
)

func lookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

// A caller nobody detected is not a person: the zero value is a script.
func TestTheZeroCallerIsNotAPerson(t *testing.T) {
	var c Caller
	if c.IsPerson() || c.IsAgent() || c.Kind != Script {
		t.Errorf("zero caller = %+v", c)
	}
}

// noAgentAbove is a look at the processes above that reached the first
// process of the system and found no agent.
func noAgentAbove() (string, bool) { return "", true }

// A terminal alone is not a person. With an agent's variable set, or an agent
// among the processes above, the caller is an agent whatever the terminal says.
func TestATerminalAloneNeverMakesAnAgentAPerson(t *testing.T) {
	for _, v := range []string{
		"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "GEMINI_CLI", "CODEX_SANDBOX", "CODEX_THREAD_ID",
		"CURSOR_AGENT", "ZOYYA_AGENT", "AI_AGENT",
	} {
		// A variable counts whatever its value: an agent must not clear a stop with =0.
		for _, val := range []string{"1", "0", "false", ""} {
			c := Detect(lookup(map[string]string{v: val}), true, noAgentAbove)
			if !c.IsAgent() || c.IsPerson() || c.Agent == "" {
				t.Errorf("%s=%q with a terminal: %+v, want an agent", v, val, c)
			}
		}
	}
	c := Detect(lookup(nil), true, func() (string, bool) { return "Claude Code", false })
	if !c.IsAgent() || c.Agent != "Claude Code" {
		t.Errorf("an agent among the ancestors, with a terminal: %+v", c)
	}
}

func TestPersonScriptAndTheLoginFromThisComputer(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		terminal bool
		want     Kind
	}{
		{"terminal, nothing else", nil, true, Person},
		{"no terminal", nil, false, Script},
		{"ssh login from another computer", map[string]string{"SSH_CONNECTION": "192.0.2.7 51000 192.0.2.9 22"}, true, Person},
		{"ssh login from this computer", map[string]string{"SSH_CONNECTION": "127.0.0.1 51000 127.0.0.1 22"}, true, Script},
		{"ssh login from this computer, IPv6", map[string]string{"SSH_CONNECTION": "::1 51000 ::1 22"}, true, Script},
		{"ssh login to the computer's own address", map[string]string{"SSH_CONNECTION": "192.168.1.5 51000 192.168.1.5 22"}, true, Script},
		{"ssh login to its own address, IPv6", map[string]string{"SSH_CONNECTION": "2001:db8::5 51000 2001:db8::5 22"}, true, Script},
		{"ssh login to its own address, IPv4 in IPv6", map[string]string{"SSH_CONNECTION": "::ffff:192.168.1.5 51000 192.168.1.5 22"}, true, Script},
		{"an ssh value that cannot be read", map[string]string{"SSH_CONNECTION": "x"}, true, Script},
		{"an empty ssh value", map[string]string{"SSH_CONNECTION": ""}, true, Script},
		{"an agent without a terminal", map[string]string{"AI_AGENT": "1"}, false, Agent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Detect(lookup(tt.env), tt.terminal, noAgentAbove).Kind; got != tt.want {
				t.Errorf("kind = %v, want %v", got, tt.want)
			}
		})
	}
}

// A look at the processes above that did not finish makes the caller unknown,
// never a person, with or without a terminal. A nil look did not happen.
func TestALookThatDidNotFinishIsNeverAPerson(t *testing.T) {
	notDone := func() (string, bool) { return "", false }
	for _, terminal := range []bool{true, false} {
		for name, look := range map[string]func() (string, bool){"not done": notDone, "nil": nil} {
			c := Detect(lookup(nil), terminal, look)
			if c.IsPerson() || c.Kind != Unknown {
				t.Errorf("terminal=%v, look %s: %+v, want unknown", terminal, name, c)
			}
		}
	}
}

// The walks that stop before the first process of the system, through the
// person check: none of them is a person.
func TestAWalkThatStopsEarlyIsNotAPerson(t *testing.T) {
	tests := []struct {
		name  string
		table ProcTable
		pid   int
	}{
		{"70 shells above an agent: the walk stops at its cap", deepTable(70), 1000},
		{"a parent that cannot be read", fakeTable{10: {PPID: 9, Name: "zoyya"}}, 10},
		{"no process table (Windows)", nil, 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Detect(lookup(nil), true, func() (string, bool) { return AncestorAgent(tt.table, tt.pid) })
			if c.IsPerson() || c.Kind != Unknown {
				t.Errorf("caller = %+v, want unknown", c)
			}
		})
	}
}

// Detect looks at the processes above only when the environment shows no
// agent.
func TestDetectLooksAtTheAncestorsOnlyWhenNeeded(t *testing.T) {
	calls := 0
	look := func() (string, bool) { calls++; return "", true }
	if c := Detect(lookup(nil), true, look); !c.IsPerson() || calls != 1 {
		t.Errorf("person: %+v after %d looks", c, calls)
	}
	calls = 0
	if c := Detect(lookup(map[string]string{"CLAUDECODE": "1"}), true, look); !c.IsAgent() || calls != 0 {
		t.Errorf("agent by variable: %+v after %d looks, want no look", c, calls)
	}
}

type fakeTable map[int]Proc

func (f fakeTable) Proc(pid int) (Proc, bool) { p, ok := f[pid]; return p, ok }

// deepTable is n shells in a chain from pid 1000 up, with an agent above the
// last one and the first process of the system above the agent.
func deepTable(n int) fakeTable {
	t := fakeTable{}
	for pid := 1000; pid < 1000+n; pid++ {
		t[pid] = Proc{PPID: pid + 1, Name: "sh"}
	}
	t[1000+n] = Proc{PPID: 1, Name: "claude"}
	return t
}

// chain is n shells in a chain from pid 1000 up to the first process of the
// system, with no agent.
func chain(n int) fakeTable {
	t := fakeTable{}
	for pid := 1000; pid < 1000+n; pid++ {
		t[pid] = Proc{PPID: pid + 1, Name: "sh"}
	}
	t[1000+n-1] = Proc{PPID: 1, Name: "sh"}
	return t
}

func TestAncestorAgent(t *testing.T) {
	envOf := func(m map[string]string) func(string) (string, bool) { return lookup(m) }
	tests := []struct {
		name  string
		table ProcTable
		pid   int
		want  string
		done  bool
	}{
		{"a harness program above", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 8, Name: "zsh"}, 8: {PPID: 1, Name: "claude"},
		}, 10, "Claude Code", false},
		{"a node harness named by its script", fakeTable{
			10: {PPID: 9, Name: "zoyya"},
			9:  {PPID: 1, Name: "node", Args: []string{"node", "--max-old-space-size=4096", "/usr/lib/node_modules/@google/gemini-cli/cli.js"}},
		}, 10, "Gemini CLI", false},
		{"a python harness started with -m", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 1, Name: "python3", Args: []string{"python3", "-m", "aider"}},
		}, 10, "Aider", false},
		{"an agent variable in a process above", fakeTable{
			10: {PPID: 9, Name: "zoyya"},
			9:  {PPID: 1, Name: "zsh", Env: envOf(map[string]string{"CODEX_SANDBOX": "seatbelt"})},
		}, 10, "Codex", false},
		{"no agent above, up to the first process", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 8, Name: "zsh"}, 8: {PPID: 1, Name: "Terminal"},
		}, 10, "", true},
		{"a program that only looks like one", fakeTable{
			10: {PPID: 1, Name: "zoyya", Args: []string{"zoyya", "rule", "show", "claude"}},
		}, 10, "", true},
		{"64 processes up to the first: the whole chain is read", chain(64), 1000, "", true},
		{"65 processes: the walk stops at its cap", chain(65), 1000, "", false},
		{"an agent above 70 shells is past the cap", deepTable(70), 1000, "", false},
		{"an agent above 60 shells is found", deepTable(60), 1000, "Claude Code", false},
		{"a loop in the table", fakeTable{10: {PPID: 11, Name: "a"}, 11: {PPID: 10, Name: "b"}}, 10, "", false},
		{"a process that cannot be read", fakeTable{10: {PPID: 9, Name: "zoyya"}}, 10, "", false},
		{"a parent outside the visible table", fakeTable{10: {PPID: 0, Name: "zoyya"}}, 10, "", false},
		{"no process table", nil, 10, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, done := AncestorAgent(tt.table, tt.pid)
			if got != tt.want || done != tt.done {
				t.Errorf("AncestorAgent = %q, done %v; want %q, done %v", got, done, tt.want, tt.done)
			}
		})
	}
}

func TestParseProcStat(t *testing.T) {
	ppid, name, ok := parseProcStat("1234 (node (worker) x) S 77 1234 1234 0 -1 4194304")
	if !ok || ppid != 77 || name != "node (worker) x" {
		t.Errorf("got %d %q %v", ppid, name, ok)
	}
	for _, bad := range []string{"", "1234 node S 77", "1234 (x) S"} {
		if _, _, ok := parseProcStat(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParsePS(t *testing.T) {
	p, ok := parsePS("  431 /usr/local/bin/claude --resume\n")
	if !ok || p.PPID != 431 || p.Name != "claude" || len(p.Args) != 2 {
		t.Errorf("got %+v %v", p, ok)
	}
	if a := programAgent(p); a != "Claude Code" {
		t.Errorf("agent = %q", a)
	}
	for _, bad := range []string{"", "431", "x /bin/zsh"} {
		if _, ok := parsePS(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// The /proc reader gives the parent, the name, the command line and the environment.
func TestProcFS(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "42")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"stat":    "42 (zsh) S 7 42 42 0 -1 0",
		"cmdline": "zsh\x00-l\x00",
		"environ": "HOME=/home/a\x00CURSOR_AGENT=1\x00",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, ok := procFS{root: root}.Proc(42)
	if !ok || p.PPID != 7 || p.Name != "zsh" || len(p.Args) != 2 || p.Args[1] != "-l" {
		t.Fatalf("proc = %+v %v", p, ok)
	}
	if a := AgentName(p.Env); a != "Cursor" {
		t.Errorf("agent in the environment = %q", a)
	}
	if _, ok := (procFS{root: root}).Proc(43); ok {
		t.Error("a process that is not there was found")
	}
}
