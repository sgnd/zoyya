// Command notices writes THIRD_PARTY_NOTICES from the Go module dependency
// tree and fails when a module's licence is not on the allow list.
//
//	go run ./tools/notices          write the file
//	go run ./tools/notices -check   fail when the file is stale or a licence is not allowed
//
// It judges the modules that are linked into the two commands, zoyya and
// zoyyad, on Linux, macOS and Windows, with and without cgo, and prints the
// list of them. A module that is only in the module graph is not judged.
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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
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
		mods, err := goLinked()
		if err != nil {
			return err
		}
		entries, err := collect(mods, ".")
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, summary(entries))
		data := render(entries)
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
	return goCommandEnv(nil, args...)
}

// goCommandEnv is goCommand with more settings for the go command.
func goCommandEnv(env []string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly"), env...)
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

// linkedCommands are the commands the check judges the build of.
var linkedCommands = []string{"./cmd/zoyya", "./cmd/zoyyad"}

// linkedSettings are the builds the check covers: each system the commands
// ship for, with and without cgo.
var linkedSettings = func() [][]string {
	var out [][]string
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, cgo := range []string{"0", "1"} {
			out = append(out, []string{"GOOS=" + goos, "CGO_ENABLED=" + cgo})
		}
	}
	return out
}()

// goLinked returns every module that has a package linked into one of the
// commands in one of the builds, once each. A module that is not in the
// module cache has no Dir, which collect reports.
func goLinked() ([]Module, error) {
	var all []byte
	for _, env := range linkedSettings {
		args := append([]string{"list", "-deps", "-json=Module"}, linkedCommands...)
		out, err := goCommandEnv(env, args...)
		if err != nil {
			return nil, errors.New("go list -deps failed")
		}
		all = append(all, out...)
	}
	return parseModules(bytes.NewReader(all))
}
