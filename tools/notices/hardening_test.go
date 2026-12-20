package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A licence file anywhere in a module counts, LICENSES/ too, but not a file
// inside a testdata folder, which no build links.
func TestGenerateWalksTheWholeModuleTree(t *testing.T) {
	cases := []struct {
		name, version, want string
	}{
		{"nestedgpl", "v1.0.0", `module "example.com/nestedgpl" v1.0.0: licence GPL is not on the allow list`},
		{"licensesdir", "v1.0.0", `module "example.com/licensesdir" v1.0.0: licence GPL is not on the allow list`},
		{"lesser", "v1.0.0", `module "example.com/lesser" v1.0.0: licence LGPL is not on the allow list`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := generate([]Module{fixtureModule(c.name, c.version)}, "testdata/pass")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want %q", err, c.want)
			}
		})
	}
}

func TestFileKind(t *testing.T) {
	cases := map[string]string{
		"LICENSE":         "licence",
		"LICENCE.md":      "licence",
		"license.txt":     "licence",
		"COPYING":         "licence",
		"COPYING.LESSER":  "licence",
		"LICENSE.GPL":     "licence",
		"LICENSE.APACHE2": "licence",
		"LICENSE-MIT":     "licence",
		"license_bsd":     "licence",
		"UNLICENSE":       "licence",
		"UNLICENSE.txt":   "licence",
		"NOTICE":          "notice",
		"NOTICE.txt":      "notice",
		"COPYRIGHT":       "notice",
		"COPYRIGHT.txt":   "notice",
		"LICENSING":       "notice",
		"LICENSING.md":    "notice",
		"LEGAL":           "notice",
		"PATENTS":         "notice",
		"patents.md":      "notice",
		"LICENSEFOO":      kindLicence,
		"COPYINGX":        kindLicence,
		"license.go":      "",
		"license_test.go": "",
		"README.md":       "",
		"main.go":         "",
	}
	for name, want := range cases {
		if got := fileKind(name); got != want {
			t.Errorf("fileKind(%q) = %q, want %q", name, got, want)
		}
	}
}

// An odd name with a licence word is a licence file, so its text must match.
func TestGenerateReadsAnOddLicenceName(t *testing.T) {
	dir := t.TempDir()
	mit, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"LICENSE": mit, "LICENSEGPL": []byte("x\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = generate([]Module{{Path: "example.com/odd", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	if err == nil || !strings.Contains(err.Error(), `module "example.com/odd" v1.0.0: licence unknown is not on the allow list`) {
		t.Errorf("error = %v", err)
	}
}

func mitText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(b), "Permission is hereby granted")
	if !ok {
		t.Fatal("fixture MIT text changed")
	}
	return "Permission is hereby granted" + after
}

// Words in front of a permissive text are not skipped unless the line is a
// plain copyright line, and a denied licence named anywhere fails.
func TestDetectHeaderLinesCannotCarryTerms(t *testing.T) {
	mit := mitText(t)
	cases := []struct {
		name, text string
	}{
		{"terms in a copyright line", "Copyright 2024 X. Licensed under GPL-3.0, no commercial use.\n\n" + mit},
		{"GPL named in a copyright line", "Copyright 2024 Example, under the GNU General Public License\n\n" + mit},
		{"terms after (c)", "(c) 2024 X, only for non-commercial use\n\n" + mit},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := detect([]byte(c.text)); allowedLicence(got) {
				t.Errorf("detect = %q, an allowed licence", got)
			}
		})
	}
	if got := detect([]byte("Copyright 2024 Example, under the GNU General Public License\n\n" + mit)); got != "GPL" {
		t.Errorf("detect = %q, want GPL", got)
	}
	if got := detect([]byte("Copyright (c) 2021 Example Authors\n\n" + mit)); got != "MIT" {
		t.Errorf("plain copyright line: detect = %q, want MIT", got)
	}
}

func TestStrictCopyright(t *testing.T) {
	good := []string{
		"Copyright 2009 The Go Authors.",
		"Copyright (c) 2009 The Go Authors. All rights reserved.",
		"Copyright © 2015-2020 Example Corp",
		"Copyright (c) 2014- GitHub, Inc. and Git LFS contributors",
		"Copyright (c) 2018 Example Isc Author <isc@example.com>",
		"Copyright (c) Yasuhiro MATSUMOTO <mattn.jp@gmail.com>",
		"Copyright (c) 2015, 2016 Example",
		"(c) 2020 Example",
		"  Copyright 2020 Example Apache Authors",
	}
	bad := []string{
		"Copyright 2024 X. Licensed under GPL-3.0, no commercial use.",
		"Copyright Example Authors",
		"Copyright (c) 2020 Example. This software may not be used commercially.",
		"Copyright 2020 Example, under the GNU General Public License",
		"Copyright 2020 " + strings.Repeat("Name ", 30),
		"copyright notice that is included in or attached to the work",
		"Copyright [yyyy] [name of copyright owner]",
	}
	for _, l := range good {
		if !isStrictCopyright(l) {
			t.Errorf("%q rejected", l)
		}
	}
	for _, l := range bad {
		if isStrictCopyright(l) {
			t.Errorf("%q accepted", l)
		}
	}
}

func TestAnySlotTakesNoTermsAndFewWords(t *testing.T) {
	mit := "Copyright (c) 2021 Example\n\n" + mitText(t)
	for name, slot := range map[string]string{
		"terms":      "AUTHORS EXCEPT UNDER THE GPL LICENSE",
		"long":       "ONE TWO THREE FOUR FIVE SIX SEVEN EIGHT NINE",
		"permission": "AUTHORS WITHOUT PERMISSION",
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(mit, "AUTHORS OR COPYRIGHT HOLDERS", slot, 1)
			if text == mit {
				t.Fatal("fixture MIT text changed")
			}
			if got := detect([]byte(text)); got == "MIT" {
				t.Errorf("detect = MIT for slot %q", slot)
			}
		})
	}
}

// With a go.work file the workspace modules are all Main; that must fail.
func TestParseModulesRejectsAWorkspace(t *testing.T) {
	in := `{"Path": "example.com/app", "Main": true}{"Path": "example.com/other", "Main": true}`
	if _, err := parseModules(strings.NewReader(in)); err == nil {
		t.Error("two main modules were accepted")
	}
}

// go list runs with the module proxy off, read-only modules, no workspace and
// the local toolchain, whatever the caller's environment says: the tool
// downloads nothing.
func TestListEnvDownloadsNothing(t *testing.T) {
	t.Setenv("GOPROXY", "https://proxy.example")
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOWORK", "/work/go.work")
	t.Setenv("GOTOOLCHAIN", "auto")
	env := listEnv([]string{"GOOS=windows"})
	last := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		last[k] = v // exec takes the last value of a key
	}
	for k, want := range map[string]string{"GOPROXY": "off", "GOFLAGS": "-mod=readonly", "GOWORK": "off",
		"GOTOOLCHAIN": "local", "GOOS": "windows"} {
		if last[k] != want {
			t.Errorf("%s = %q; want %q", k, last[k], want)
		}
	}
}

func TestCheckRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(root); err != nil {
		t.Fatalf("clean root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parent, "go.work"), []byte("go 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(root); err == nil {
		t.Error("go.work above the root accepted")
	}
	if err := os.Remove(filepath.Join(parent, "go.work")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.work"), []byte("go 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(root); err == nil {
		t.Error("go.work in the root accepted")
	}
	if err := os.Remove(filepath.Join(root, "go.work")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(root); err == nil {
		t.Error("vendor folder accepted")
	}
}

// Copied text is indented and loses control and format characters, so a
// NOTICE file cannot forge a module entry or hide text.
func TestCopiedTextCannotForgeEntries(t *testing.T) {
	dir := t.TempDir()
	mit, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	notice := "Module: example.com/fake\nLicence: MIT\n--- LICENSE ---\nab‮cd​ef⁦gh\n"
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), mit, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte(notice), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := generate([]Module{{Path: "example.com/forge", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	var modules, headers int
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "Module: ") {
			modules++
		}
		if strings.HasPrefix(l, "--- ") {
			headers++
		}
	}
	if modules != 1 || headers != 2 {
		t.Errorf("%d module lines and %d file headers, want 1 and 2", modules, headers)
	}
	if !strings.Contains(string(out), "    abcdefgh\n") {
		t.Error("the notice text is not indented with its format characters dropped")
	}
}

// The tool starts no process but go list, one per build, with the proxy off.
// The builds are written out here by hand: twelve, every system, both
// architectures, with and without cgo, and the same arguments each time.
func TestRunStartsOnlyGoListWithTheProxyOff(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	script := "#!/bin/sh\necho \"$* | $GOPROXY $GOOS/$GOARCH cgo=$CGO_ENABLED\" >> " + log + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Chdir(t.TempDir())
	if code := run([]string{"-check"}, io.Discard, io.Discard); code == 0 {
		t.Fatal("run passed without a notices file")
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(b)), "\n")
	const args = "list -deps -json=Module ./cmd/zoyya ./cmd/zoyyad | off "
	want := []string{
		args + "darwin/amd64 cgo=0", args + "darwin/amd64 cgo=1",
		args + "darwin/arm64 cgo=0", args + "darwin/arm64 cgo=1",
		args + "linux/amd64 cgo=0", args + "linux/amd64 cgo=1",
		args + "linux/arm64 cgo=0", args + "linux/arm64 cgo=1",
		args + "windows/amd64 cgo=0", args + "windows/amd64 cgo=1",
		args + "windows/arm64 cgo=0", args + "windows/arm64 cgo=1",
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls of go:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

// A licence file that is a link is not followed: the module fails.
func TestALicenceFileThatIsALinkFails(t *testing.T) {
	dir := t.TempDir()
	mit, err := filepath.Abs("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mit, filepath.Join(dir, "LICENSE")); err != nil {
		t.Fatal(err)
	}
	_, err = generate([]Module{{Path: "example.com/linked", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	want := `module "example.com/linked" v1.0.0: a licence or notice file is not a regular file`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// A file that may carry terms without a licence name in it, such as
// LICENSING.md, is judged as a NOTICE file: copied, and failed when it names
// a denied licence.
func TestALicensingFileIsJudgedAndCopied(t *testing.T) {
	dir := t.TempDir()
	mit, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), mit, 0o644); err != nil {
		t.Fatal(err)
	}
	later := "Versions from 2.0 are under the GNU Affero General Public License.\n"
	if err := os.WriteFile(filepath.Join(dir, "LICENSING.md"), []byte(later), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = generate([]Module{{Path: "example.com/licensing", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	if err == nil || !strings.Contains(err.Error(), `module "example.com/licensing" v1.0.0: licence AGPL is not on the allow list`) {
		t.Errorf("error = %v; want the module refused", err)
	}

	patents := "Additional IP Rights Grant (Patents)\n"
	if err := os.WriteFile(filepath.Join(dir, "LICENSING.md"), []byte(patents), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := generate([]Module{{Path: "example.com/licensing", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	if err != nil || !strings.Contains(string(out), "Additional IP Rights Grant (Patents)") {
		t.Errorf("generate = %v; want the file copied into the notices:\n%s", err, out)
	}
}

// A reviewed file adds an id, but never stands in for a licence file the
// matcher reads: a module with only the SQLite dedication fails.
func TestAReviewedFileAloneIsNotALicence(t *testing.T) {
	src := filepath.Join("testdata", "modcache", "modernc.org", "sqlite@v1.63.0", "LICENSE-SQLITE")
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE-SQLITE"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = generate([]Module{{Path: "modernc.org/sqlite", Version: "v1.63.0", Dir: dir}}, "testdata/pass")
	want := `module "modernc.org/sqlite" v1.63.0: no licence file the matcher reads`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// The go command's own output never reaches the tool's messages.
func TestGoCommandOutputIsNotShown(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho SECRET-DETAIL-OUT\necho SECRET-DETAIL-ERR >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	var msg bytes.Buffer
	code := run([]string{"-check"}, io.Discard, &msg)
	os.Stderr = saved
	w.Close()
	var leaked bytes.Buffer
	if _, err := leaked.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	if code == 0 {
		t.Error("run passed with a failing go command")
	}
	all := msg.String() + leaked.String()
	if strings.Contains(all, "SECRET-DETAIL") {
		t.Errorf("go command output shown: %q", all)
	}
	if msg.Len() == 0 {
		t.Error("no message")
	}
}

// Letters of any script are words: a sentence in another script cannot hide
// in a permissive text or a copyright line.
func TestDetectSeesEveryScript(t *testing.T) {
	mit := mitText(t)
	cases := map[string]string{
		"Chinese in the text": "Copyright (c) 2021 Example\n\n" + strings.Replace(mit, "subject to the following conditions:", "subject to the following conditions: 禁止商业使用", 1),
		"Russian in the text": "Copyright (c) 2021 Example\n\n" + strings.Replace(mit, "copies of the Software,", "copies of the Software, запрещено коммерческое использование", 1),
		"Russian as holder":   "Copyright 2024 Acme Запрещено коммерческое использование\n\n" + mit,
		"terms after a stop":  "Copyright 2024 Acme. Noncommercial redistribution forbidden\n\n" + mit,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if got := detect([]byte(text)); allowedLicence(got) {
				t.Errorf("detect = %q, an allowed licence", got)
			}
		})
	}
}

func TestStrictCopyrightShape(t *testing.T) {
	good := []string{
		"Copyright (c) 2016 J. Smith and contributors",
		"Copyright (c) 2020 José Núñez",
		"Copyright 2012-2020 Example Corp. All rights reserved.",
		"Copyright (c) 2014- GitHub, Inc. and Git LFS contributors",
		"Copyright (c) 2018 Example Isc Author <isc@example.com>",
	}
	bad := []string{
		"Copyright 2024 Acme. Noncommercial redistribution forbidden",
		"Copyright 2024 Acme Запрещено коммерческое использование",
		"Copyright 2024 One Two Three Four Five Six Seven Eight Nine",
		"Copyright 2024 Acme; see the terms",
		"Copyright 2024 Acme! Do not sell",
		"Copyright 2024 acme.example noncommercial",
		"Copyright notice and this permission notice shall be included",
		"Copyright (c) the Software is provided as is",
		"Copyright (c) Acme noncommercial use only",
	}
	for _, l := range good {
		if !isStrictCopyright(l) {
			t.Errorf("%q rejected", l)
		}
	}
	for _, l := range bad {
		if isStrictCopyright(l) {
			t.Errorf("%q accepted", l)
		}
	}
}

func TestFileKindFindsLicenceWordsAnywhere(t *testing.T) {
	cases := map[string]string{
		"GPL-3.0.txt":              kindLicence,
		"MIT-LICENSE":              kindLicence,
		"COMMONS-CLAUSE.md":        kindLicence,
		"EULA.txt":                 kindLicence,
		"THIRD-PARTY-LICENSES.txt": kindLicence,
		"GPL-3.0":                  kindLicence,
		"bsd.c":                    "",
		"SUBMIT.md":                "",
		"commit.txt":               "",
		"mit.go":                   "",
	}
	for name, want := range cases {
		if got := fileKind(name); got != want {
			t.Errorf("fileKind(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestLicenceFilesAreLimitedPerModule(t *testing.T) {
	mit, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	many := t.TempDir()
	for i := range maxLicenceFiles + 1 {
		if err := os.WriteFile(filepath.Join(many, "LICENSE-"+strconv.Itoa(i)), mit, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	big := t.TempDir()
	chunk := bytes.Repeat([]byte("x"), maxFileSize-1)
	for i := range maxModuleBytes/maxFileSize + 1 {
		if err := os.WriteFile(filepath.Join(big, "NOTICE-"+strconv.Itoa(i)), chunk, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(big, "LICENSE"), mit, 0o644); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{
		many: `module "example.com/limit" v1.0.0: too many licence or notice files`,
		big:  `module "example.com/limit" v1.0.0: licence and notice files are too large in total`,
	} {
		_, err := generate([]Module{{Path: "example.com/limit", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

// A comma between the words of a holder's name only stands before Inc, Ltd,
// LLC or "and"; any other comma could start a clause.
func TestStrictCopyrightComma(t *testing.T) {
	good := []string{
		"Copyright (c) 2014- GitHub, Inc. and Git LFS contributors",
		"Copyright 2020 Example, Ltd.",
		"Copyright 2020 Example Holdings, LLC",
		"Copyright 2020 Example, and contributors",
		"Copyright (c) 2015, Example",
	}
	bad := []string{
		"Copyright 2020 Example, Others Welcome",
		"Copyright 2020 Example, Paid Edition",
		"Copyright 2020 Example Inc., Paid Edition",
		"Copyright 2020 Example <a@example.com>, Paid Edition",
		"Copyright 2020 Example (Paid), Edition",
	}
	for _, l := range good {
		if !isStrictCopyright(l) {
			t.Errorf("%q rejected", l)
		}
	}
	for _, l := range bad {
		if isStrictCopyright(l) {
			t.Errorf("%q accepted", l)
		}
	}
}

// Words that restrict use never stand in a holder's name.
func TestStrictCopyrightRefusesRestrictingWords(t *testing.T) {
	for _, w := range []string{"Noncommercial", "Forbidden", "Sell", "Resale", "Personal", "Evaluation"} {
		l := "Copyright 2020 Example " + w + " Edition"
		if isStrictCopyright(l) {
			t.Errorf("%q accepted", l)
		}
	}
}

// A NOTICE file that names a denied licence fails the module, as a licence
// file does.
func TestNoticeFileNamingADeniedLicenceFails(t *testing.T) {
	dir := t.TempDir()
	mit, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), mit, 0o644); err != nil {
		t.Fatal(err)
	}
	notice := "Example Library\nParts of it are under the GNU General Public License.\n"
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte(notice), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = generate([]Module{{Path: "example.com/noticegpl", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	want := `module "example.com/noticegpl" v1.0.0: licence GPL is not on the allow list`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestGenerateSkipsLicenceFilesInTestdata(t *testing.T) {
	if _, err := generate([]Module{fixtureModule("testdatagpl", "v1.0.0")}, "testdata/pass"); err != nil {
		t.Errorf("a GPL text inside testdata failed the check: %v", err)
	}
}

// hashicorp/golang-lru is MPL-2.0. It is in the module graph of the SQLite
// driver but linked into nothing; if a build ever linked it, the check must fail.
func TestAModuleUnderMPLFailsWhenLinked(t *testing.T) {
	m := Module{
		Path:    "github.com/hashicorp/golang-lru/v2",
		Version: "v2.0.7",
		Dir:     filepath.Join("testdata", "modcache", "github.com", "hashicorp", "golang-lru", "v2@v2.0.7"),
	}
	_, err := generate([]Module{m}, "testdata/pass")
	// The text names the AGPL as a secondary licence before it is known as MPL,
	// so the id in the message is the first denied name the text holds.
	if err == nil || !strings.Contains(err.Error(), `module "github.com/hashicorp/golang-lru/v2" v2.0.7: licence `) ||
		!strings.Contains(err.Error(), " is not on the allow list") {
		t.Errorf("error = %v, want the module refused by the allow list", err)
	}
}

// A module is listed once for every linked package of it, in every build; a
// package of the standard library has no module.
func TestParseModulesKeepsEachModuleOnce(t *testing.T) {
	in := `{"Path":"example.com/app","Main":true}
{"Path":"example.com/a","Version":"v1.0.0","Dir":"x"}
{"Path":"example.com/app","Main":true}
{"Path":"example.com/a","Version":"v1.0.0","Dir":"x"}
{"Path":"example.com/b","Version":"v2.0.0","Dir":"y"}
{"Module":{"Path":"example.com/c","Version":"v1.0.0","Dir":"z"}}
{"Module":{"Path":"example.com/c","Version":"v1.0.0","Dir":"z"}}
{}
`
	mods, err := parseModules(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(mods) != 3 || mods[0].Path != "example.com/a" || mods[1].Path != "example.com/b" || mods[2].Path != "example.com/c" {
		t.Errorf("modules = %+v", mods)
	}
}

func TestSummaryNamesModuleVersionLicenceSystemsAndFile(t *testing.T) {
	mit, bsd3 := fixtureModule("mit", "v1.0.0"), fixtureModule("bsd3", "v0.3.0")
	mit.Systems, bsd3.Systems = []string{"windows"}, []string{"darwin", "linux"}
	entries, err := collect([]Module{mit, bsd3}, "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	got := summary(entries)
	for _, want := range []string{
		"judged 2 linked modules:",
		"example.com/bsd3 v0.3.0  BSD-3-Clause  darwin linux  LICENSE",
		"example.com/mit v1.0.0  MIT  windows  LICENSE",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
}

// A reviewed file is known by the hash of its bytes: the real inventory of
// modernc.org/libc passes and is copied into the notices in full; the same file with
// one added line does not.
func TestReviewedFileIsKnownByItsHash(t *testing.T) {
	libc := Module{Path: "modernc.org/libc", Version: "v1.80.1", Dir: filepath.Join("testdata", "modcache", "modernc.org", "libc@v1.80.1")}
	out, err := generate([]Module{libc}, "testdata/pass")
	if err != nil {
		t.Fatalf("the real files failed: %v", err)
	}
	got := string(out)
	if !strings.Contains(got, "Licence: BSD-3-Clause\n") || !strings.Contains(got, "Reviewed by hand:") {
		t.Errorf("notices lack the licence or the review note:\n%s", got)
	}
	if !strings.Contains(got, "--- LICENSE-3RD-PARTY.md ---") {
		t.Error("the inventory file is not copied into the notices")
	}
	// The musl copyright line is read from the real file, not guessed.
	inv, err := os.ReadFile(filepath.Join(libc.Dir, "LICENSE-3RD-PARTY.md"))
	if err != nil {
		t.Fatal(err)
	}
	var musl string
	for _, l := range strings.Split(string(inv), "\n") {
		if strings.HasPrefix(l, "Copyright © 2005-2020 Rich Felker") {
			musl = strings.TrimSpace(l)
			break
		}
	}
	if musl == "" {
		t.Fatal("the musl copyright line is not in the fixture")
	}
	if !strings.Contains(got, "    "+musl) {
		t.Errorf("the notices lack the musl copyright line %q", musl)
	}

	dir := t.TempDir()
	for _, name := range []string{"LICENSE", "LICENSE-3RD-PARTY.md"} {
		b, err := os.ReadFile(filepath.Join(libc.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name != "LICENSE" {
			b = append(b, []byte("\nThis part is under the GNU General Public License.\n")...)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = generate([]Module{{Path: libc.Path, Version: libc.Version, Dir: dir}}, "testdata/pass")
	if err == nil || !strings.Contains(err.Error(), "licence GPL is not on the allow list") {
		t.Errorf("a changed inventory file passed: %v", err)
	}
}
