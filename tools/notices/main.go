// Command notices writes THIRD_PARTY_NOTICES from the Go module dependency
// tree and fails when a module's licence is not on the allow list.
//
//	go run ./tools/notices          write the file
//	go run ./tools/notices -check   fail when the file is stale or a licence is not allowed
//
// Run it from the repository root. It is a development tool, not part of zoyya.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
)

const noticesFile = "THIRD_PARTY_NOTICES"

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("notices", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "fail when "+noticesFile+" is stale or a licence is not allowed; write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	err := func() error {
		env, err := goEnv()
		if err != nil {
			return err
		}
		if err := checkEnv(env); err != nil {
			return err
		}
		if err := checkRoot("."); err != nil {
			return err
		}
		mods, err := goList()
		if err != nil {
			return err
		}
		data, err := generate(mods, ".")
		if err != nil {
			return err
		}
		if *checkOnly {
			return check(noticesFile, data)
		}
		return os.WriteFile(noticesFile, data, 0o644)
	}()
	if err != nil {
		fmt.Fprintf(stderr, "notices: %v\n", err)
		return 1
	}
	return 0
}

// goCommand runs the go command with workspaces off and go.mod read only.
// Its own error output is dropped: messages here are fixed text.
func goCommand(args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly")
	return cmd.Output()
}

// envKeys are the go settings checkEnv reads.
var envKeys = []string{"GOFLAGS", "GOSUMDB", "GONOSUMDB", "GONOSUMCHECK", "GOINSECURE", "GOPRIVATE", "GOWORK"}

// goEnv reads the settings as the go command sees them, from the
// environment and the go env file alike.
func goEnv() (map[string]string, error) {
	cmd := exec.Command("go", append([]string{"env", "-json"}, envKeys...)...)
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("go env failed")
	}
	env := map[string]string{}
	if json.Unmarshal(out, &env) != nil {
		return nil, errors.New("go env output is not valid")
	}
	return env, nil
}

// goList returns every module of the dependency tree, direct and indirect.
// A module that is not in the module cache has no Dir, which generate reports.
func goList() ([]Module, error) {
	out, err := goCommand("list", "-m", "-json", "all")
	if err != nil {
		return nil, errors.New("go list -m -json all failed")
	}
	return parseModules(bytes.NewReader(out))
}
