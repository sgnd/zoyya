// Package caller says who runs a command: a person, an AI agent, or a script.
//
// A terminal proves nothing: an agent runs its commands in a pty, and a
// program that logs in to its own machine gets a terminal from sshd. So a
// caller is a person only when there is a terminal for a person to answer at,
// no variable that agent harnesses set, and a look at every process above this
// one, up to the first process of the system, that found no agent. A look that
// did not finish (too many processes, a process it could not read, a system
// whose processes it cannot list) makes the caller unknown, never a person.
//
// This is a check before the real one: a program of the same user that leaves
// the process tree, or types into a terminal it does not own, is out of reach.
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
	// Unknown is a caller whose processes above could not all be looked at:
	// it may be an agent, so it is never a person.
	Unknown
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

// fromThisComputer reports an ssh login that may come from this computer: a
// program that logs in to its own machine gets a terminal from sshd, so that
// terminal proves no person. SSH_CONNECTION is "client port server port". The
// login is from this computer when the client address is a loopback address
// or the server address itself; a value that cannot be read counts as this
// computer too.
func fromThisComputer(lookup func(string) (string, bool)) bool {
	v, ok := lookup("SSH_CONNECTION")
	if !ok {
		return false
	}
	f := strings.Fields(v)
	if len(f) != 4 {
		return true
	}
	client, server := net.ParseIP(f[0]), net.ParseIP(f[2])
	return client == nil || server == nil || client.IsLoopback() || client.Equal(server)
}

// Detect says who runs the command. terminal says whether a person could
// answer at a terminal (standard input and standard error are both
// terminals). ancestors looks at the processes above this one: it names the
// agent it found, and done says the look reached the first process of the
// system. A nil ancestors is a look that did not happen.
//
// An agent's variable, or an agent among the processes above, makes an agent.
// A look that did not finish makes the caller unknown. Then a terminal makes a
// person, unless the login came from this computer.
func Detect(lookup func(string) (string, bool), terminal bool, ancestors func() (agent string, done bool)) Caller {
	if a := AgentName(lookup); a != "" {
		return Caller{Kind: Agent, Agent: a}
	}
	var agent string
	var done bool
	if ancestors != nil {
		agent, done = ancestors()
	}
	switch {
	case agent != "":
		return Caller{Kind: Agent, Agent: agent}
	case !done:
		return Caller{Kind: Unknown}
	case terminal && !fromThisComputer(lookup):
		return Caller{Kind: Person}
	}
	return Caller{Kind: Script}
}
