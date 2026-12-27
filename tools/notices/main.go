// Command notices writes THIRD_PARTY_NOTICES from the Go modules linked into
// zoyya and zoyyad, and fails when a module's licence is not on the allow
// list.
//
//	go run ./tools/notices          write the file
//	go run ./tools/notices -check   fail when the file is not what this run writes, or a licence is not allowed
//
// It judges the modules that have a package linked into one of the two
// commands, zoyya and zoyyad, on Linux, macOS and Windows, for amd64 and
// arm64, with and without cgo, and prints the list of them with the systems
// each is linked on. A module that is only in the module graph is not
// judged. It reads the module cache only: the one process it starts is
// `go list`, with the module proxy off, so nothing is downloaded and a
// module missing from the cache fails the run.
//
// Run it from the repository root. It is a development tool, not part of zoyya.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
)

const noticesFile = "THIRD_PARTY_NOTICES"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("notices", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "fail when "+noticesFile+" is not what this run writes or a licence is not allowed; write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	err := func() error {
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
		sum, err := goSumHash(".")
		if err != nil {
			return err
		}
		sets, err := readData(".", dataSets)
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, summary(entries))
		data := render(entries, sum, sets)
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

// listEnv is the environment of go list: workspaces off, go.mod read only,
// the module proxy off so that nothing is downloaded, the local toolchain
// only, and the build's own settings last.
func listEnv(build []string) []string {
	fixed := []string{"GOWORK=off", "GOFLAGS=-mod=readonly", "GOPROXY=off", "GOTOOLCHAIN=local"}
	return append(append(os.Environ(), fixed...), build...)
}

// goList runs go list with the settings of one build. Its own error output
// is dropped: messages here are fixed text.
func goList(build []string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Env = listEnv(build)
	return cmd.Output()
}

// linkedCommands are the commands the check judges the build of.
var linkedCommands = []string{"./cmd/zoyya", "./cmd/zoyyad"}

// build is one setting the commands are built with.
type build struct {
	goos, goarch, cgo string
}

func (b build) env() []string {
	return []string{"GOOS=" + b.goos, "GOARCH=" + b.goarch, "CGO_ENABLED=" + b.cgo}
}

// builds are the settings the check covers: each system the commands ship
// for, on amd64 and arm64, with and without cgo.
var builds = func() []build {
	var out []build
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			for _, cgo := range []string{"0", "1"} {
				out = append(out, build{goos, goarch, cgo})
			}
		}
	}
	return out
}()

// goLinked returns every module that has a package linked into one of the
// commands in one of the builds, once each, with the systems it is linked
// on. A module that is not in the module cache has no Dir, which collect
// reports.
func goLinked() ([]Module, error) {
	args := append([]string{"-deps", "-json=Module"}, linkedCommands...)
	var outs [][]byte
	for _, b := range builds {
		out, err := goList(b.env(), args...)
		if err != nil {
			return nil, fmt.Errorf("go list -deps failed for %s/%s with CGO_ENABLED=%s", b.goos, b.goarch, b.cgo)
		}
		outs = append(outs, out)
	}
	return mergeBuilds(builds, outs)
}

// mergeBuilds reads the go list output of each build and returns each
// module once, with the systems of the builds that link it, sorted.
func mergeBuilds(bs []build, outs [][]byte) ([]Module, error) {
	if len(outs) != len(bs) {
		return nil, errors.New("a build has no go list output")
	}
	var all []Module
	index := map[string]int{}
	for i, out := range outs {
		mods, err := parseModules(bytes.NewReader(out))
		if err != nil {
			return nil, err
		}
		for _, m := range mods {
			key := m.Path + "@" + m.Version
			j, ok := index[key]
			if !ok {
				m.Systems = nil
				j = len(all)
				index[key] = j
				all = append(all, m)
			}
			if !slices.Contains(all[j].Systems, bs[i].goos) {
				all[j].Systems = append(all[j].Systems, bs[i].goos)
			}
		}
	}
	for i := range all {
		slices.Sort(all[i].Systems)
	}
	return all, nil
}
