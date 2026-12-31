// Command zoyya is the entry point of the zoyya command line, a per-program
// firewall and network monitor. It hands the arguments to the command table
// in internal/cli.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/cli"
	"github.com/sgnd/zoyya/internal/daemon/transport"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWith(args, stdout, stderr, socket{path: transport.DefaultPath(), show: showPrompt(os.Stderr)})
}

// runWith runs the command line against the zoyyad that sock reaches.
func runWith(args []string, stdout, stderr io.Writer, sock socket) int {
	return cli.Run(args, cli.Env{
		Stdout:           stdout,
		Stderr:           stderr,
		Version:          version,
		StdoutIsTerminal: isTerminal(stdout),
		Caller:           detectCaller,
		Daemon:           sock.do,
		Service:          serviceManager(),
		Admin:            func() bool { return os.Geteuid() == 0 },
		Home:             personHome,
		PersonAgent:      personAgent,
		Interrupt: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		},
		OpenKeys: func() (cli.Keys, error) { return openKeys(os.Stdin) },
		Width:    func() int { return terminalWidth(os.Stdout) },
	})
}

// isTerminal reports whether w is a terminal. Anything else (a pipe, a file,
// /dev/null, a program that reads the output) gets the JSON envelope, unless
// -o says text.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && fdIsTerminal(f.Fd())
}

// detectCaller says who runs this command: a person, an AI agent or a script.
// A terminal alone does not make a person (see package caller). The look at
// the processes above this one costs a few reads, so it runs once, and only
// when something asks.
var detectCaller = sync.OnceValue(func() caller.Caller {
	terminal := isTerminal(os.Stdin) && isTerminal(os.Stderr)
	return caller.Detect(os.LookupEnv, terminal, caller.ParentAgent)
})
