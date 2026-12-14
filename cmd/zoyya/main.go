// Command zoyya is a per-program firewall and network monitor for the
// command line. This is the bootstrap: the command grammar lands next.
package main

import (
	"fmt"
	"io"
	"os"
)

// notBuilt is what every command answers until its work lands.
const notBuilt = "zoyya: not built yet\n"

func run(stderr io.Writer) int {
	fmt.Fprint(stderr, notBuilt)
	return 1
}

func main() { os.Exit(run(os.Stderr)) }
