package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A licence file anywhere in a module counts, testdata and LICENSES/ too.
func TestGenerateWalksTheWholeModuleTree(t *testing.T) {
	cases := []struct {
		name, version, want string
	}{
		{"nestedgpl", "v1.0.0", `module "example.com/nestedgpl" v1.0.0: licence GPL is not on the allow list`},
		{"testdatagpl", "v1.0.0", `module "example.com/testdatagpl" v1.0.0: licence GPL is not on the allow list`},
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

func TestCheckEnv(t *testing.T) {
	clean := map[string]string{"GOFLAGS": "", "GOSUMDB": "sum.golang.org", "GONOSUMDB": "", "GONOSUMCHECK": "", "GOINSECURE": "", "GOPRIVATE": "", "GOWORK": ""}
	if err := checkEnv(clean); err != nil {
		t.Errorf("clean env: %v", err)
	}
	off := map[string]string{"GOWORK": "off"}
	if err := checkEnv(off); err != nil {
		t.Errorf("GOWORK=off: %v", err)
	}
	for k, v := range map[string]string{
		"GOFLAGS":      "-mod=mod",
		"GOSUMDB":      "off",
		"GONOSUMDB":    "example.com",
		"GONOSUMCHECK": "1",
		"GOINSECURE":   "example.com",
		"GOPRIVATE":    "example.com",
		"GOWORK":       "/work/go.work",
	} {
		env := map[string]string{}
		for ck, cv := range clean {
			env[ck] = cv
		}
		env[k] = v
		err := checkEnv(env)
		if err == nil {
			t.Errorf("%s=%s accepted", k, v)
			continue
		}
		if strings.Contains(err.Error(), v) {
			t.Errorf("%s: error carries the value", k)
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
	code := run([]string{"-check"}, &msg)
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
