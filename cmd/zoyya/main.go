// Command zoyya is the entry point of the zoyya command line, a per-program
// firewall and network monitor. It hands the arguments to the command table
// in internal/cli.
package main

import (
	"io"
	"os"

	"github.com/sgnd/zoyya/internal/cli"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return cli.Run(args, cli.Env{
		Stdout:   stdout,
		Stderr:   stderr,
		Version:  version,
		Terminal: isTerminal(stdout),
	})
}

// isTerminal reports whether stdout is a terminal. Anything else (a pipe, a
// file, a program that reads the output) gets the JSON envelope, unless -o
// says text.
func isTerminal(stdout io.Writer) bool {
	f, ok := stdout.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
