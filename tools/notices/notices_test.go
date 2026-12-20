package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden notices file of the fixture")

// fixtureModules reads the go list stream of the passing fixture and points
// each module directory into testdata.
func fixtureModules(t *testing.T) []Module {
	t.Helper()
	f, err := os.Open("testdata/pass/modules.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mods, err := parseModules(f)
	if err != nil {
		t.Fatal(err)
	}
	for i := range mods {
		mods[i].Dir = filepath.Join("testdata", mods[i].Dir)
	}
	return mods
}

// The licence files of real modules, copied unchanged from the module cache.
// The file extension names the licence a reader finds in it.
func TestDetectRealLicenceTexts(t *testing.T) {
	files, err := filepath.Glob("testdata/real/*")
	if err != nil || len(files) == 0 {
		t.Fatalf("no real licence texts found: %v", err)
	}
	for _, f := range files {
		want := strings.TrimPrefix(filepath.Ext(f), ".")
		t.Run(filepath.Base(f), func(t *testing.T) {
			text, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if got := detect(text); got != want {
				t.Errorf("detect = %q, want %q", got, want)
			}
		})
	}
}

func fixtureModule(name, version string) Module {
	return Module{
		Path:    "example.com/" + name,
		Version: version,
		Dir:     filepath.Join("testdata", "modcache", "example.com", name+"@"+version),
	}
}

func TestParseModulesSkipsTheMainModule(t *testing.T) {
	mods := fixtureModules(t)
	var got []string
	for _, m := range mods {
		got = append(got, m.Path)
	}
	want := []string{"example.com/mit", "example.com/apache", "example.com/bsd3", "example.com/isc", "example.com/indirect"}
	if !slices.Equal(got, want) {
		t.Errorf("modules = %v, want %v", got, want)
	}
}

func TestParseModulesRejectsBrokenInput(t *testing.T) {
	if _, err := parseModules(strings.NewReader(`{"Path": "example.com/a", "Version": `)); err == nil {
		t.Error("truncated JSON was accepted")
	}
}

func TestDetectEachFixtureLicence(t *testing.T) {
	cases := []struct {
		file string
		want string
	}{
		{"mit@v1.0.0/LICENSE", "MIT"},
		{"apache@v2.1.0/LICENSE", "Apache-2.0"},
		{"bsd3@v0.3.0/LICENSE", "BSD-3-Clause"},
		{"isc@v1.1.0/LICENSE", "ISC"},
		{"indirect@v0.1.0/LICENCE.md", "MIT"},
		{"gpl@v1.0.0/COPYING", "GPL"},
		{"unknown@v1.0.0/LICENSE", idUnknown},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", "modcache", "example.com", c.file))
			if err != nil {
				t.Fatal(err)
			}
			if got := detect(b); got != c.want {
				t.Errorf("detect = %q, want %q", got, c.want)
			}
		})
	}
}

// Variants that real licence files use, written by hand from the published texts.
func TestDetectKnownVariants(t *testing.T) {
	bsd2 := "Copyright (c) 2015, Example\nAll rights reserved.\n\n" +
		"Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n\n" +
		"* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.\n\n" +
		"* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.\n\n" +
		"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.\n"
	isc := "Copyright (c) 2004 Example\r\n\r\n" +
		"Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.\r\n\r\n" +
		"THIS SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.\r\n"
	apacheNoAppendix, err := os.ReadFile("testdata/modcache/example.com/apache@v2.1.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	cut, _, ok := bytes.Cut(apacheNoAppendix, []byte("   APPENDIX:"))
	if !ok {
		t.Fatal("fixture Apache text has no appendix")
	}
	noEnd, _, ok := bytes.Cut(cut, []byte("   END OF TERMS"))
	if !ok {
		t.Fatal("fixture Apache text has no end line")
	}
	_, boilerplate, ok := bytes.Cut(apacheNoAppendix, []byte("third-party archives.\n"))
	if !ok {
		t.Fatal("fixture Apache text has no appendix instructions")
	}
	cases := []struct {
		name, text, want string
	}{
		{"BSD-2-Clause with bullets", bsd2, "BSD-2-Clause"},
		{"ISC old wording with CRLF", isc, "ISC"},
		{"Apache-2.0 without appendix", string(cut), "Apache-2.0"},
		{"Apache-2.0 without the end line", string(noEnd), "Apache-2.0"},
		{"Apache-2.0 with the filled boilerplate only", string(cut) + string(boilerplate), "Apache-2.0"},
		{"Apache-2.0 with the boilerplate but no end line", string(noEnd) + string(boilerplate), idUnknown},
		{"AGPL", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n", "AGPL"},
		{"LGPL", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1\n", "LGPL"},
		{"MPL", "Mozilla Public License Version 2.0\n", "MPL"},
		{"SSPL", "Server Side Public License\nVERSION 1\n", "SSPL"},
		{"BUSL", "Business Source License 1.1\n", "BUSL"},
		{"empty", "", idUnknown},
		{"title only", "MIT License\n", idUnknown},
		{"copyright only", "Copyright (c) 2020 Example\n", idUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := detect([]byte(c.text)); got != c.want {
				t.Errorf("detect = %q, want %q", got, c.want)
			}
		})
	}
}

func TestCompileTemplateRejectsBrokenMarkers(t *testing.T) {
	for _, tmpl := range []string{"a {{opt}} b", "a {{/opt}} b", "a {{any b", "a {{bogus}} b"} {
		if _, err := compileTemplate(tmpl); err == nil {
			t.Errorf("%q compiled", tmpl)
		}
	}
	// Every allowed licence has a template, but public domain, which only a
	// reviewed file adds.
	if len(templates) != len(allowed)-1 {
		t.Errorf("%d templates for %d allowed licences", len(templates), len(allowed))
	}
}

// A permissive text with one added restriction is not that licence.
func TestDetectRejectsAnAddedSentence(t *testing.T) {
	b, err := os.ReadFile("testdata/modcache/example.com/mit@v1.0.0/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"before": "Do not use this for commercial purposes.\n\n" + string(b),
		"after":  string(b) + "\nDo not use this for commercial purposes.\n",
		"inside": strings.Replace(string(b), "subject to the following conditions:", "subject to the following conditions: no commercial use,", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got := detect([]byte(text)); got != idUnknown {
				t.Errorf("detect = %q, want %q", got, idUnknown)
			}
		})
	}
}

func TestAllowListIsThePermissiveFiveAndTheSQLiteDedication(t *testing.T) {
	for _, id := range []string{"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "public-domain"} {
		if !allowedLicence(id) {
			t.Errorf("%s is not allowed", id)
		}
	}
	if len(allowed) != 6 {
		t.Errorf("allow list has %d entries, want 6", len(allowed))
	}
	for id, reason := range allowed {
		if reason == "" {
			t.Errorf("%s has no reason", id)
		}
	}
}

// Public domain is allowed only as the reviewed dedication of the SQLite
// source: no template can find it, and one reviewed file alone adds it.
func TestPublicDomainComesOnlyFromTheSQLiteDedication(t *testing.T) {
	for _, tm := range templates {
		if tm.id == idPublicDomain {
			t.Errorf("a template finds %s", idPublicDomain)
		}
	}
	var adds []string
	for _, r := range reviewedFiles {
		if r.id != "" {
			adds = append(adds, r.module+" "+r.file+" "+r.id)
		}
	}
	if want := []string{"modernc.org/sqlite LICENSE-SQLITE public-domain"}; !slices.Equal(adds, want) {
		t.Errorf("reviewed files that add an id: %q; want %q", adds, want)
	}
}

// The real dedication of modernc.org/sqlite adds public-domain beside the
// module's BSD-3-Clause. The same text with one word changed is no longer
// the reviewed file, and fails.
func TestTheSQLiteDedicationAddsPublicDomain(t *testing.T) {
	sqlite := Module{Path: "modernc.org/sqlite", Version: "v1.63.0", Dir: filepath.Join("testdata", "modcache", "modernc.org", "sqlite@v1.63.0")}
	out, err := generate([]Module{sqlite}, "testdata/pass")
	if err != nil {
		t.Fatalf("the real files failed: %v", err)
	}
	if !strings.Contains(string(out), "Licence: BSD-3-Clause, public-domain\n") {
		t.Errorf("the notices lack the public domain id:\n%s", out)
	}
	dir := t.TempDir()
	for _, name := range []string{"LICENSE", "LICENSE-SQLITE"} {
		b, err := os.ReadFile(filepath.Join(sqlite.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "LICENSE-SQLITE" {
			b = bytes.Replace(b, []byte("any purpose"), []byte("one purpose"), 1)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err = generate([]Module{{Path: sqlite.Path, Version: sqlite.Version, Dir: dir}}, "testdata/pass")
	if err == nil || !strings.Contains(err.Error(), `module "modernc.org/sqlite" v1.63.0: licence unknown is not on the allow list`) {
		t.Errorf("a changed dedication: %v; want the module refused", err)
	}
}

func TestAllowListRejectsEveryOtherLicence(t *testing.T) {
	for _, id := range []string{"GPL", "AGPL", "LGPL", "MPL", "SSPL", "BUSL", "EPL", "CDDL", idUnknown, idNone, "", "mit", "MIT OR GPL"} {
		if allowedLicence(id) {
			t.Errorf("%q is allowed", id)
		}
	}
}

func TestGenerateMatchesTheGoldenFile(t *testing.T) {
	got, err := generate(fixtureModules(t), "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	golden := "testdata/pass/THIRD_PARTY_NOTICES"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("generated notices differ from %s", golden)
	}
}

// Facts the golden file must hold, written here by hand so the golden file is
// not its own only check.
func TestGenerateNamesEachModuleInPathOrder(t *testing.T) {
	got, err := generate(fixtureModules(t), "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	order := []string{
		"Module: example.com/apache\nVersion: v2.1.0\nLicence: Apache-2.0\n",
		"Module: example.com/bsd3\nVersion: v0.3.0\nLicence: BSD-3-Clause\n",
		"Module: example.com/indirect\nVersion: v0.1.0\nLicence: MIT\n",
		"Module: example.com/isc\nVersion: v1.1.0\nLicence: ISC\n",
		"Module: example.com/mit\nVersion: v1.0.0\nLicence: MIT\n",
	}
	last := -1
	for _, want := range order {
		i := strings.Index(s, want)
		if i < 0 {
			t.Fatalf("notices lack %q", want)
		}
		if i < last {
			t.Errorf("%q is out of order", want)
		}
		last = i
	}
	for _, want := range []string{
		"  Copyright (c) 2021 Example Mit Authors\n",
		"  Copyright 2020 Example Apache Authors\n",
		"  Copyright (c) 2019 The Example Bsd Authors. All rights reserved.\n",
		"--- NOTICE ---\n    Example Apache Library\n",
		"    This product includes software developed at Example Corp.\n",
		"--- LICENCE.md ---\n    The MIT License (MIT)\n",
		"https://go.dev/LICENSE",
		"Third-party modules: 5\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("notices lack %q", want)
		}
	}
	if strings.Contains(s, "[yyyy]") || strings.Contains(s, "\r") {
		t.Error("notices hold a placeholder line or a carriage return")
	}
}

func TestGenerateIsByteIdenticalWhateverTheOrder(t *testing.T) {
	mods := fixtureModules(t)
	first, err := generate(mods, "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(mods)
	second, err := generate(mods, "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("two generations differ")
	}
}

func TestGenerateWithNoModulesSaysSo(t *testing.T) {
	got, err := generate(nil, t.TempDir()) // no go.sum is needed without modules
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, want := range []string{"zoyya currently links no third-party code.", "BSD-3-Clause", "https://go.dev/LICENSE"} {
		if !strings.Contains(s, want) {
			t.Errorf("notices lack %q", want)
		}
	}
	if strings.Contains(s, "Module:") {
		t.Error("notices name a module")
	}
}

func TestGenerateFailsForEachBadModule(t *testing.T) {
	cases := []struct {
		name    string
		mod     Module
		wantMsg string
	}{
		{"GPL", fixtureModule("gpl", "v1.0.0"), `module "example.com/gpl" v1.0.0: licence GPL is not on the allow list`},
		{"no licence file", fixtureModule("nolicence", "v1.0.0"), `module "example.com/nolicence" v1.0.0: licence none is not on the allow list`},
		{"unknown text", fixtureModule("unknown", "v1.0.0"), `module "example.com/unknown" v1.0.0: licence unknown is not on the allow list`},
		{"not in the module cache", Module{Path: "example.com/gone", Version: "v1.0.0"}, `module "example.com/gone" v1.0.0: not in the module cache`},
		{"replaced", Module{Path: "example.com/mit", Version: "v1.0.0", Dir: fixtureModule("mit", "v1.0.0").Dir, Replace: &Module{Path: "../mit"}}, `module "example.com/mit" v1.0.0: replace directives are not allowed`},
		{"go list error", Module{Path: "example.com/err", Version: "v1.0.0", Error: &ModuleError{Err: "secret detail"}}, `module "example.com/err" v1.0.0: go list reported an error`},
		{"bad path", Module{Path: "example.com/a\nModule: evil", Version: "v1.0.0"}, `a module path or version is not valid`},
		{"bad version", Module{Path: "example.com/a", Version: "-v1"}, `a module path or version is not valid`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mods := append(fixtureModules(t), c.mod)
			out, err := generate(mods, "testdata/pass")
			if err == nil {
				t.Fatal("generate passed")
			}
			if out != nil {
				t.Error("generate returned notices with an error")
			}
			if !strings.Contains(err.Error(), c.wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err, c.wantMsg)
			}
			// The message is fixed text: it never carries file or tool content.
			for _, leak := range []string{"commercial", "fixture stands in", "secret detail", "evil"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error carries content %q", leak)
				}
			}
		})
	}
}

func TestGenerateReportsEveryBadModuleSorted(t *testing.T) {
	mods := []Module{fixtureModule("unknown", "v1.0.0"), fixtureModule("gpl", "v1.0.0"), fixtureModule("mit", "v1.0.0")}
	_, err := generate(mods, "testdata/pass")
	if err == nil {
		t.Fatal("generate passed")
	}
	msg := err.Error()
	g, u := strings.Index(msg, "example.com/gpl"), strings.Index(msg, "example.com/unknown")
	if g < 0 || u < 0 || g > u {
		t.Errorf("error = %q, want both modules in path order", msg)
	}
}

func TestGenerateNeedsGoSumWhenThereAreModules(t *testing.T) {
	_, err := generate([]Module{fixtureModule("mit", "v1.0.0")}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "go.sum is missing") {
		t.Errorf("error = %v, want go.sum is missing", err)
	}
}

func TestLicenceFileTooLargeFails(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("a "), maxFileSize)
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := generate([]Module{{Path: "example.com/big", Version: "v1.0.0", Dir: dir}}, "testdata/pass")
	if err == nil || !strings.Contains(err.Error(), `module "example.com/big" v1.0.0: a licence or notice file is too large`) {
		t.Errorf("error = %v", err)
	}
}

// The notices name the hash of go.sum, so a change of go.sum alone makes the
// committed file fail the check.
func TestCheckFailsWhenGoSumChanged(t *testing.T) {
	root := t.TempDir()
	sum, err := os.ReadFile("testdata/pass/go.sum")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.sum"), sum, 0o644); err != nil {
		t.Fatal(err)
	}
	mods := []Module{fixtureModule("mit", "v1.0.0")}
	committed, err := generate(mods, root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, noticesFile)
	if err := os.WriteFile(path, committed, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.sum"), append(sum, "example.com/new v1.0.0 h1:x=\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	now, err := generate(mods, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(path, now); err == nil {
		t.Fatal("the notices of the old go.sum passed")
	}
}

// Each module comes once, with the systems of the builds that link it.
func TestMergeBuildsNamesTheSystemsOfEachModule(t *testing.T) {
	bs := []build{{"darwin", "arm64", "0"}, {"linux", "amd64", "0"}, {"linux", "arm64", "1"}}
	outs := [][]byte{
		[]byte(`{"Module":{"Path":"example.com/a","Version":"v1.0.0","Dir":"x"}}{"Module":{"Path":"example.com/b","Version":"v1.0.0","Dir":"y"}}`),
		[]byte(`{"Module":{"Path":"example.com/a","Version":"v1.0.0","Dir":"x"}}`),
		[]byte(`{"Module":{"Path":"example.com/a","Version":"v1.0.0","Dir":"x"}}{"ImportPath":"fmt"}`),
	}
	mods, err := mergeBuilds(bs, outs)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range mods {
		got[m.Path] = strings.Join(m.Systems, " ")
	}
	if len(mods) != 2 || got["example.com/a"] != "darwin linux" || got["example.com/b"] != "darwin" {
		t.Fatalf("modules %+v; want a on darwin and linux, b on darwin", mods)
	}
	mit := fixtureModule("mit", "v1.0.0")
	mit.Systems = []string{"darwin", "windows"}
	out, err := generate([]Module{mit}, "testdata/pass")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "Licence: MIT\nLinked on: darwin, windows\n") {
		t.Errorf("the notices do not name the systems:\n%s", out)
	}
}

func TestCheckComparesWithTheCommittedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "THIRD_PARTY_NOTICES")
	want := []byte("fresh\n")
	if err := check(path, want); err == nil {
		t.Error("a missing file passed the check")
	}
	if err := os.WriteFile(path, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := check(path, want); err == nil || !strings.Contains(err.Error(), "run make notices") {
		t.Errorf("a stale file: error = %v", err)
	}
	if err := os.WriteFile(path, want, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := check(path, want); err != nil {
		t.Errorf("a fresh file failed: %v", err)
	}
}
