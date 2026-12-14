// Package caller says who runs a command: a person, an AI agent, or a script.
//
// A terminal proves nothing: an agent runs its commands in a pty, and a
// program that logs in to its own machine gets a terminal from sshd. So a
// caller is a person only when there is a terminal for a person to answer at
// and nothing says an agent runs the command: no variable that agent harnesses
// set, and no agent among the processes above this one. A caller nobody
// detected is a script, never a person.
package caller

import (
	"net"
	"strings"
)

// Kind is who makes a call.
type Kind int

const (
	// Script is no person and no AI agent (a cron job, a pipeline). It is the
	// zero value, so a caller that was never detected is not a person.
	Script Kind = iota
	// Person is someone at a terminal.
	Person
	// Agent is an AI agent.
	Agent
)

// Caller is who makes a call.
type Caller struct {
	Kind  Kind
	Agent string // the agent's name, for the audit record
}

// IsPerson reports a person as the caller.
func (c Caller) IsPerson() bool { return c.Kind == Person }

// IsAgent reports an AI agent as the caller.
func (c Caller) IsAgent() bool { return c.Kind == Agent }

// agentVars are environment variables AI coding agents set in the shells they
// run commands in. ZOYYA_AGENT and AI_AGENT are for any other agent. A harness
// that sets more than one is listed with each, so clearing one variable does
// not make the agent a script.
var agentVars = []struct{ env, name string }{
	{"CLAUDECODE", "Claude Code"},
	{"CLAUDE_CODE_ENTRYPOINT", "Claude Code"},
	{"GEMINI_CLI", "Gemini CLI"},
	{"CODEX_SANDBOX", "Codex"},
	{"CODEX_THREAD_ID", "Codex"},
	{"CURSOR_AGENT", "Cursor"},
	{"ZOYYA_AGENT", "An AI agent"},
	{"AI_AGENT", "An AI agent"},
}

// AgentName is the AI agent the environment lookup describes, or "" for a
// person or a script. A variable that is there counts whatever its value,
// also 0, false and empty: an agent told to run `CLAUDECODE=0 zoyya ...` must
// not turn its own stops off.
func AgentName(lookup func(string) (string, bool)) string {
	for _, a := range agentVars {
		if _, ok := lookup(a.env); ok {
			return a.name
		}
	}
	return ""
}

// fromThisComputer reports an ssh login whose client is this computer (a
// loopback address in SSH_CONNECTION): a program that logs in to its own
// machine gets a terminal from sshd, so that terminal proves no person.
func fromThisComputer(lookup func(string) (string, bool)) bool {
	v, _ := lookup("SSH_CONNECTION")
	client, _, _ := strings.Cut(v, " ")
	ip := net.ParseIP(client)
	return ip != nil && ip.IsLoopback()
}

// From is the caller an environment lookup describes. terminal says whether
// a person could answer at a terminal (standard input and standard error are
// both terminals). It does not look at the processes above this one: Detect does.
func From(lookup func(string) (string, bool), terminal bool) Caller {
	if a := AgentName(lookup); a != "" {
		return Caller{Kind: Agent, Agent: a}
	}
	if terminal && !fromThisComputer(lookup) {
		return Caller{Kind: Person}
	}
	return Caller{Kind: Script}
}

// Detect is From, then a look at the processes above this one: an agent
// among them makes the caller an agent whatever the environment says.
// ancestors names that agent, or returns "". A nil ancestors skips the look.
func Detect(lookup func(string) (string, bool), terminal bool, ancestors func() string) Caller {
	c := From(lookup, terminal)
	if c.Kind == Agent || ancestors == nil {
		return c
	}
	if a := ancestors(); a != "" {
		return Caller{Kind: Agent, Agent: a}
	}
	return c
}
