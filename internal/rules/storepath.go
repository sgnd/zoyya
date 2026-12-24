package rules

import "strings"

// Package managers that put the version in the path of a program. A rule on
// such a path with an identity pin keeps matching after an upgrade: both
// paths are read without their version part, the rest must be equal byte for
// byte, and the pin must match.
const nixStore = "/nix/store/"

var cellars = []string{
	"/opt/homebrew/Cellar/",
	"/usr/local/Cellar/",
	"/home/linuxbrew/.linuxbrew/Cellar/",
}

// versionless returns a path with its version part taken out, and false when
// the path is not a clean Nix or Homebrew store path. Any empty, "." or ".."
// component makes it not one, so a path cannot step out of its package.
func versionless(path string) (string, bool) {
	for _, part := range strings.Split(path[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	if rest, ok := strings.CutPrefix(path, nixStore); ok {
		dir, file, ok := strings.Cut(rest, "/")
		if !ok {
			return "", false
		}
		name, ok := nixName(dir)
		if !ok {
			return "", false
		}
		return nixStore + name + "/" + file, true
	}
	for _, cellar := range cellars {
		rest, ok := strings.CutPrefix(path, cellar)
		if !ok {
			continue
		}
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) != 3 {
			return "", false
		}
		// parts: formula, version, path inside the version.
		return cellar + parts[0] + "/" + parts[2], true
	}
	return "", false
}

// nixName reads a store directory "<hash>-<name>-<version>" and returns its
// name. The hash is 32 characters of Nix's base32 alphabet. The version starts
// at the first "-" that a digit follows, as Nix splits a name; a directory
// without a version has no version part to ignore and is not read.
func nixName(dir string) (string, bool) {
	const hashLen = 32
	if len(dir) < hashLen+2 || dir[hashLen] != '-' {
		return "", false
	}
	for i := range hashLen {
		if !strings.ContainsRune("0123456789abcdfghijklmnpqrsvwxyz", rune(dir[i])) {
			return "", false
		}
	}
	nv := dir[hashLen+1:]
	for i := 1; i+1 < len(nv); i++ {
		if nv[i] == '-' && nv[i+1] >= '0' && nv[i+1] <= '9' {
			return nv[:i], true
		}
	}
	return "", false
}

// sameStoreProgram reports whether two paths name the same program of a Nix
// or Homebrew store, of any version. Paths outside a store are never the
// same here: they compare exactly elsewhere.
func sameStoreProgram(rule, path string) bool {
	a, ok := versionless(rule)
	if !ok {
		return false
	}
	b, ok := versionless(path)
	return ok && a == b
}
