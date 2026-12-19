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

// A terminal alone is not a person. With an agent's variable set, or an agent
// among the processes above, the caller is an agent whatever the terminal says.
func TestATerminalAloneNeverMakesAnAgentAPerson(t *testing.T) {
	for _, v := range []string{
		"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "GEMINI_CLI", "CODEX_SANDBOX", "CODEX_THREAD_ID",
		"CURSOR_AGENT", "ZOYYA_AGENT", "AI_AGENT",
	} {
		// A variable counts whatever its value: an agent must not clear a stop with =0.
		for _, val := range []string{"1", "0", "false", ""} {
			c := From(lookup(map[string]string{v: val}), true)
			if !c.IsAgent() || c.IsPerson() || c.Agent == "" {
				t.Errorf("%s=%q with a terminal: %+v, want an agent", v, val, c)
			}
		}
	}
	c := Detect(lookup(nil), true, func() string { return "Claude Code" })
	if !c.IsAgent() || c.Agent != "Claude Code" {
		t.Errorf("an agent among the ancestors, with a terminal: %+v", c)
	}
}

func TestPersonScriptAndTheLoopbackLogin(t *testing.T) {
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
		{"an agent without a terminal", map[string]string{"AI_AGENT": "1"}, false, Agent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := From(lookup(tt.env), tt.terminal).Kind; got != tt.want {
				t.Errorf("kind = %v, want %v", got, tt.want)
			}
		})
	}
}

// Detect looks at the processes above only when the environment shows no
// agent, and a nil look is skipped.
func TestDetectLooksAtTheAncestorsOnlyWhenNeeded(t *testing.T) {
	calls := 0
	look := func() string { calls++; return "" }
	if c := Detect(lookup(nil), true, look); !c.IsPerson() || calls != 1 {
		t.Errorf("person: %+v after %d looks", c, calls)
	}
	calls = 0
	if c := Detect(lookup(map[string]string{"CLAUDECODE": "1"}), true, look); !c.IsAgent() || calls != 0 {
		t.Errorf("agent by variable: %+v after %d looks, want no look", c, calls)
	}
	if c := Detect(lookup(nil), true, nil); !c.IsPerson() {
		t.Errorf("nil look: %+v", c)
	}
}

type fakeTable map[int]Proc

func (f fakeTable) Proc(pid int) (Proc, bool) { p, ok := f[pid]; return p, ok }

func TestAncestorAgent(t *testing.T) {
	envOf := func(m map[string]string) func(string) (string, bool) { return lookup(m) }
	tests := []struct {
		name  string
		table fakeTable
		pid   int
		want  string
	}{
		{"a harness program above", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 8, Name: "zsh"}, 8: {PPID: 1, Name: "claude"},
		}, 10, "Claude Code"},
		{"a node harness named by its script", fakeTable{
			10: {PPID: 9, Name: "zoyya"},
			9:  {PPID: 1, Name: "node", Args: []string{"node", "--max-old-space-size=4096", "/usr/lib/node_modules/@google/gemini-cli/cli.js"}},
		}, 10, "Gemini CLI"},
		{"a python harness started with -m", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 1, Name: "python3", Args: []string{"python3", "-m", "aider"}},
		}, 10, "Aider"},
		{"an agent variable in a process above", fakeTable{
			10: {PPID: 9, Name: "zoyya"},
			9:  {PPID: 1, Name: "zsh", Env: envOf(map[string]string{"CODEX_SANDBOX": "seatbelt"})},
		}, 10, "Codex"},
		{"no agent above", fakeTable{
			10: {PPID: 9, Name: "zoyya"}, 9: {PPID: 8, Name: "zsh"}, 8: {PPID: 1, Name: "Terminal"},
		}, 10, ""},
		{"a loop in the table ends", fakeTable{10: {PPID: 11, Name: "a"}, 11: {PPID: 10, Name: "b"}}, 10, ""},
		{"a process that cannot be read", fakeTable{10: {PPID: 9, Name: "zoyya"}}, 10, ""},
		{"a program that only looks like one", fakeTable{
			10: {PPID: 1, Name: "zoyya", Args: []string{"zoyya", "rule", "show", "claude"}},
		}, 10, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AncestorAgent(tt.table, tt.pid); got != tt.want {
				t.Errorf("AncestorAgent = %q, want %q", got, tt.want)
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
