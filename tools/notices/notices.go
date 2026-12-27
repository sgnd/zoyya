package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// maxFileSize bounds one licence or notice file. Real ones are a few KiB.
const maxFileSize = 1 << 20

// Limits per module, past which the check fails.
const (
	maxLicenceFiles = 64
	maxModuleBytes  = 4 << 20
)

// Module is a module as go list names it: a module of `go list -m -json`,
// or the module of a package of `go list -deps -json=Module`.
type Module struct {
	Path    string
	Version string
	Main    bool
	Dir     string
	Replace *Module
	Error   *ModuleError
	// Systems are the GOOS values of the builds that link the module, set
	// by goLinked, not by go list.
	Systems []string `json:"-"`
}

// ModuleError is the error go list reports for a module. Its text is never
// shown: messages here are fixed text.
type ModuleError struct {
	Err string
}

// parseModules reads a go list stream and drops the main module. More than
// one main module means a go.work workspace, whose modules would be dropped
// unchecked, so it fails.
func parseModules(r io.Reader) ([]Module, error) {
	dec := json.NewDecoder(r)
	var mods []Module
	mains := 0
	seen := map[string]bool{}
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("the module list is not valid go list output")
		}
		m, err := moduleOf(raw)
		if err != nil {
			return nil, err
		}
		if m.Path == "" {
			continue // a package of the standard library has no module
		}
		// A module comes once for each package of it that is linked.
		key := m.Path + "@" + m.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		if m.Main {
			mains++
			continue
		}
		mods = append(mods, m)
	}
	if mains > 1 {
		return nil, errors.New("more than one main module: a go.work workspace is not supported")
	}
	return mods, nil
}

// moduleOf reads one item of go list output: a module (go list -m -json), or
// a package (go list -deps -json=Module) with the module it belongs to.
func moduleOf(raw json.RawMessage) (Module, error) {
	var pkg struct{ Module *Module }
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return Module{}, errors.New("the module list is not valid go list output")
	}
	if pkg.Module != nil {
		return *pkg.Module, nil
	}
	var m Module
	if err := json.Unmarshal(raw, &m); err != nil {
		return Module{}, errors.New("the module list is not valid go list output")
	}
	return m, nil
}

// checkRoot refuses a vendor folder, which go build would use instead of the
// checked module cache, and a go.work file in the root or above it.
func checkRoot(root string) error {
	if _, err := os.Lstat(filepath.Join(root, "vendor")); err == nil {
		return errors.New("a vendor folder is not supported: the build must use the checked module cache")
	}
	dir, err := filepath.Abs(root)
	if err != nil {
		return errors.New("the module root cannot be resolved")
	}
	for {
		if _, err := os.Lstat(filepath.Join(dir, "go.work")); err == nil {
			return errors.New("a go.work file is in the module root or above it: the notices check needs the module alone")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

var (
	validPath    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/+-]*$`)
	validVersion = regexp.MustCompile(`^v[0-9][0-9A-Za-z.+-]*$`)
	// The path of a licence or notice file is copied into the notices.
	validFileName = regexp.MustCompile(`^[A-Za-z0-9._@+/-]+$`)
)

func validModule(m Module) bool {
	return validPath.MatchString(m.Path) && validVersion.MatchString(m.Version)
}

type licenceFile struct {
	name string
	text string
}

type entry struct {
	path, version string
	systems       []string // the GOOS values of the builds that link it
	ids           []string
	copyrights    []string
	licences      []licenceFile
	notices       []licenceFile
	files         []string      // every licence, notice and reviewed file read, by path
	reviews       []licenceFile // reviewed files: name and the note about them
}

const (
	kindLicence = "licence"
	kindNotice  = "notice"
)

// Words that make any file a licence file wherever they stand in its name.
var licenceWords = []string{"LICENSE", "LICENCE", "COPYING", "EULA"}

// Licence names that make a text file a licence file when they are a whole
// part of its name, as in GPL-3.0.txt or COMMONS-CLAUSE.md.
var licenceNames = []string{"MIT", "APACHE", "APACHE2", "BSD", "ISC", "MPL", "SSPL", "BUSL", "CDDL", "EPL", "CC0", "COMMONS", "ZLIB", "WTFPL", "AFL", "OFL", "UNLICENSE"}

// Extensions of text files; other files are only licence files by a licence word.
var textExts = []string{"", ".TXT", ".MD", ".RST", ".HTML", ".HTM"}

// fileKind sorts a file of a module: kindLicence, kindNotice or "". Go
// source files are code, not licence files.
func fileKind(name string) string {
	up := strings.ToUpper(name)
	if strings.HasSuffix(up, ".GO") {
		return ""
	}
	for _, w := range licenceWords {
		if strings.Contains(up, w) {
			return kindLicence
		}
	}
	stem := up
	switch ext := filepath.Ext(up); {
	case slices.Contains(textExts, ext):
		stem = strings.TrimSuffix(up, ext)
	case strings.Trim(ext, ".0123456789") != "":
		// A real extension of another kind (bsd.c, mit.json): not a text file.
		// One of digits only is part of a version, as in GPL-3.0.
		return noticeKind(up)
	}
	parts := strings.FieldsFunc(stem, func(r rune) bool { return strings.ContainsRune("-_. ", r) })
	for _, p := range parts {
		if slices.Contains(licenceNames, p) || strings.HasPrefix(p, "GPL") || strings.HasPrefix(p, "AGPL") || strings.HasPrefix(p, "LGPL") {
			return kindLicence
		}
	}
	return noticeKind(up)
}

// Names of text files that may carry terms with no licence word in their
// name. They are judged and copied as NOTICE files.
var noticeNames = []string{"COPYRIGHT", "LICENSING", "LEGAL", "PATENTS"}

// noticeKind reports a NOTICE file: NOTICE, then nothing or a separator, or
// a text file named by noticeNames.
func noticeKind(up string) string {
	if rest, ok := strings.CutPrefix(up, "NOTICE"); ok && (rest == "" || strings.ContainsAny(rest[:1], ".-_ ")) {
		return kindNotice
	}
	if ext := filepath.Ext(up); slices.Contains(textExts, ext) && slices.Contains(noticeNames, strings.TrimSuffix(up, ext)) {
		return kindNotice
	}
	return ""
}

// inLicenceFolder reports whether a slash path lies in a LICENSES folder.
func inLicenceFolder(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if up := strings.ToUpper(p); up == "LICENSES" || up == "LICENCES" {
			return true
		}
	}
	return false
}

func readLimited(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxFileSize {
		return "", errTooLarge
	}
	return string(b), nil
}

var errTooLarge = errors.New("too large")

// clean makes a file's text safe and stable to copy: valid UTF-8, no byte
// order mark, LF line ends, no control or format characters, no trailing
// spaces.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.Map(func(r rune) rune {
		// Control and format characters (bidi, zero width, byte order mark) go.
		if r == '\n' || r == '\t' || !(unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return r
		}
		return -1
	}, s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

func copyrightLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if isStrictCopyright(l) {
			out = append(out, l)
		}
	}
	return out
}

func readModule(m Module) (entry, error) {
	fail := func(what string) error { return fmt.Errorf("module %q %s: %s", m.Path, m.Version, what) }
	switch {
	case !validModule(m):
		return entry{}, errors.New("a module path or version is not valid")
	case m.Error != nil:
		return entry{}, fail("go list reported an error")
	case m.Replace != nil:
		return entry{}, fail("replace directives are not allowed")
	case m.Dir == "":
		return entry{}, fail("not in the module cache: run go mod download")
	}
	e := entry{path: m.Path, version: m.Version, systems: slices.Clone(m.Systems)}
	var problem string
	var noticeIDs []string // denied licences a NOTICE file names
	matched := false       // a licence file the matcher read
	files, total := 0, 0
	err := filepath.WalkDir(m.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			problem = "the module directory cannot be read"
			return fs.SkipAll
		}
		if d.IsDir() {
			// Test data is not linked into a build, and the module's own
			// licence files stand beside its code, never inside testdata.
			if d.Name() == "testdata" && p != m.Dir {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(m.Dir, p)
		if err != nil {
			problem = "the module directory cannot be read"
			return fs.SkipAll
		}
		rel = filepath.ToSlash(rel)
		kind := fileKind(d.Name())
		if kind == "" && inLicenceFolder(rel) && !strings.HasSuffix(strings.ToUpper(d.Name()), ".GO") {
			kind = kindLicence
		}
		switch {
		case kind == "":
			return nil
		case !validFileName.MatchString(rel):
			problem = "a licence or notice file name is not valid"
		case !d.Type().IsRegular():
			problem = "a licence or notice file is not a regular file"
		}
		if problem != "" {
			return fs.SkipAll
		}
		if files++; files > maxLicenceFiles {
			problem = "too many licence or notice files"
			return fs.SkipAll
		}
		raw, err := readLimited(p)
		if errors.Is(err, errTooLarge) {
			problem = "a licence or notice file is too large"
			return fs.SkipAll
		}
		if err != nil {
			problem = "a licence or notice file cannot be read"
			return fs.SkipAll
		}
		if total += len(raw); total > maxModuleBytes {
			problem = "licence and notice files are too large in total"
			return fs.SkipAll
		}
		text := clean(raw)
		f := licenceFile{name: rel, text: text}
		e.files = append(e.files, rel)
		if rev, ok := reviewedFor(m.Path, rel, []byte(raw)); ok && kind == kindLicence {
			e.reviews = append(e.reviews, licenceFile{name: rel, text: rev.note})
			e.licences = append(e.licences, f)
			if rev.id != "" && !slices.Contains(e.ids, rev.id) {
				e.ids = append(e.ids, rev.id)
			}
			return nil
		}
		if kind == kindNotice {
			e.notices = append(e.notices, f)
			if id := deniedIn([]byte(raw)); id != "" {
				noticeIDs = append(noticeIDs, id)
			}
		} else {
			e.licences = append(e.licences, f)
			matched = true
			if id := detect([]byte(raw)); !slices.Contains(e.ids, id) {
				e.ids = append(e.ids, id)
			}
		}
		for _, c := range copyrightLines(text) {
			if !slices.Contains(e.copyrights, c) {
				e.copyrights = append(e.copyrights, c)
			}
		}
		return nil
	})
	if err != nil && problem == "" {
		problem = "the module directory cannot be read"
	}
	if problem != "" {
		return entry{}, fail(problem)
	}
	if !matched && len(e.reviews) > 0 {
		// A reviewed file adds an id; it never stands in for the module's
		// own licence.
		return entry{}, fail("no licence file the matcher reads")
	}
	if len(e.ids) == 0 {
		e.ids = []string{idNone}
	}
	for _, id := range noticeIDs {
		if !slices.Contains(e.ids, id) {
			e.ids = append(e.ids, id)
		}
	}
	slices.Sort(e.ids)
	for _, id := range e.ids {
		if !allowedLicence(id) {
			return entry{}, fail("licence " + id + " is not on the allow list")
		}
	}
	return e, nil
}

// generate checks every module and returns the notices file. root is the
// directory of the go.mod, where go.sum must be when there are modules.
// On any failure it returns no notices and every failure, in module order.
func generate(mods []Module, root string) ([]byte, error) {
	entries, err := collect(mods, root)
	if err != nil {
		return nil, err
	}
	sum, err := goSumHash(root)
	if err != nil {
		return nil, err
	}
	return render(entries, sum, nil), nil
}

// goSumHash is the SHA-256 of root/go.sum, or "" when there is none. The
// notices name it, so a change of go.sum makes the committed file stale.
func goSumHash(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("go.sum cannot be read")
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// collect checks every module and returns what it found, in module order.
func collect(mods []Module, root string) ([]entry, error) {
	mods = slices.Clone(mods)
	slices.SortFunc(mods, func(a, b Module) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Version, b.Version))
	})
	var errs []error
	var entries []entry
	for _, m := range mods {
		e, err := readModule(m)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		entries = append(entries, e)
	}
	if len(mods) > 0 {
		if _, err := os.Stat(filepath.Join(root, "go.sum")); err != nil {
			errs = append(errs, errors.New("go.sum is missing: every dependency must be pinned by its hash"))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return entries, nil
}

// summary lists what the check judged: module, version, licences found, the
// systems it is linked on and the files the licences were read from, one
// line each.
func summary(entries []entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "judged %d linked modules:\n", len(entries))
	for _, e := range entries {
		fmt.Fprintf(&b, "  %s %s  %s  %s  %s\n", e.path, e.version, strings.Join(e.ids, ", "),
			strings.Join(e.systems, " "), strings.Join(e.files, ", "))
	}
	return b.String()
}

const rule = "========================================================================\n"

// render writes the notices file. sum is the SHA-256 of go.sum, "" for none;
// data are the data sets the packages carry, after the modules.
func render(entries []entry, sum string, data []dataEntry) []byte {
	var b bytes.Buffer
	b.WriteString(`Third-party notices for zoyya

zoyya is licensed under the AGPL-3.0, with a commercial licence on request.
This file lists the code of others that is linked into zoyya and zoyyad on
Linux, macOS and Windows, the data of others that the packages carry, and
the licence of each part. It is written by "make notices" from the Go
modules those builds link and the data sets tools/notices names. Do not
edit it by hand.

`)
	if sum == "" {
		b.WriteString("Written for: no go.sum\n\n")
	} else {
		fmt.Fprintf(&b, "Written for: go.sum with SHA-256 %s\n\n", sum)
	}
	b.WriteString(`Go standard library and runtime
Licence: BSD-3-Clause
Licence text: https://go.dev/LICENSE

`)
	if len(entries) == 0 {
		b.WriteString("Third-party modules: none. zoyya currently links no third-party code.\n")
		b.WriteString(renderData(data))
		return b.Bytes()
	}
	fmt.Fprintf(&b, "Third-party modules: %d\n", len(entries))
	for _, e := range entries {
		b.WriteString("\n" + rule)
		fmt.Fprintf(&b, "Module: %s\nVersion: %s\nLicence: %s\n", e.path, e.version, strings.Join(e.ids, ", "))
		if len(e.systems) > 0 {
			fmt.Fprintf(&b, "Linked on: %s\n", strings.Join(e.systems, ", "))
		}
		if len(e.copyrights) == 0 {
			b.WriteString("Copyright: none found\n")
		} else {
			b.WriteString("Copyright:\n")
			for _, c := range e.copyrights {
				b.WriteString("  " + c + "\n")
			}
		}
		if len(e.reviews) > 0 {
			b.WriteString("Reviewed by hand:\n")
			for _, r := range e.reviews {
				fmt.Fprintf(&b, "  %s: %s\n", r.name, r.text)
			}
		}
		for _, f := range append(slices.Clone(e.licences), e.notices...) {
			fmt.Fprintf(&b, "\n--- %s ---\n%s\n", f.name, indent(f.text))
		}
	}
	b.WriteString(renderData(data))
	return b.Bytes()
}

// indent puts copied text four spaces in, so that no line of it can pass
// for a line of the notices file itself.
func indent(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = "    " + l
		}
	}
	return strings.Join(lines, "\n")
}

// check fails when the committed file is missing or is not want, what this
// run writes for the current go.sum and the modules linked now.
func check(path string, want []byte) error {
	got, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s is missing: run make notices", filepath.Base(path))
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s is not what make notices writes for the current go.sum and the linked modules: run make notices", filepath.Base(path))
	}
	return nil
}
