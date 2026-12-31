package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The name of the temporary file of an atomic write of NAME is
// ".NAME.tmp-" and tmpRandom random bytes in lower-case hex.
const (
	tmpMark   = ".tmp-"
	tmpRandom = 8
)

// maxLeftovers bounds the leftovers one look takes from a folder. A crash
// leaves one.
const maxLeftovers = 100

// tempName is a fresh name for the temporary file of a write of name.
func tempName(name string) string {
	var rnd [tmpRandom]byte
	_, _ = rand.Read(rnd[:]) // crypto/rand.Read never fails
	return "." + name + tmpMark + hex.EncodeToString(rnd[:])
}

// isTempName reports whether file is a name tempName gives for one of the
// files of the store, and nothing looser.
func isTempName(file string) bool {
	for _, name := range []string{RulesFile, SettingsFile} {
		rnd, ok := strings.CutPrefix(file, "."+name+tmpMark)
		if ok && len(rnd) == 2*tmpRandom && strings.Trim(rnd, "0123456789abcdef") == "" {
			return true
		}
	}
	return false
}

// Leftover is a file with the name of a temporary file of the store that no
// write is using: a write that a crash or a power cut stopped left it. The
// store never reads one.
type Leftover struct {
	Path string
	// Err is why the store leaves it where it is: it is not a file zoyyad
	// can have made (a link, a folder, a file of another account), or its
	// removal failed. nil: the next start removes it.
	Err error
}

// leftovers lists the leftovers in dir, which passes the trust check from
// strict down, and with remove takes away those that pass the trust check of
// a config file. The rest are only named. A folder that is missing or not
// trusted has none to name: nothing in it is touched. The caller holds the
// store's lock, so no write of this process is under way.
func leftovers(dir, strict string, owner uint32, remove bool) []Leftover {
	if err := walk(dir, strict, owner); err != nil {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close()
	var left []Leftover
	for _, name := range tempNames(root) {
		path := filepath.Join(dir, name)
		// Lstat and Remove never follow a link in place of the file.
		fi, err := root.Lstat(name)
		if err == nil {
			var f facts
			if f, err = factsOf(fi); err == nil {
				err = checkFile(path, f, owner)
			}
		}
		if err == nil && remove {
			if err = root.Remove(name); err == nil {
				continue
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		left = append(left, Leftover{Path: path, Err: err})
	}
	return left
}

// tempNames are the names in root that isTempName takes, at most
// maxLeftovers of them. The folder is read in steps, so a full one costs no
// memory.
func tempNames(root *os.Root) []string {
	d, err := root.Open(".")
	if err != nil {
		return nil
	}
	defer d.Close()
	var found []string
	for {
		names, err := d.Readdirnames(256)
		for _, n := range names {
			if !isTempName(n) {
				continue
			}
			if found = append(found, n); len(found) == maxLeftovers {
				return found
			}
		}
		if err != nil || len(names) == 0 {
			return found
		}
	}
}

// Leftovers names the temporary files of interrupted writes in the config
// folder and beside the last good copies, for `zoyya doctor`. It changes
// nothing: New removes them. It waits for a write that is under way, so it
// never names the file of one.
func (s *Store) Leftovers() []Leftover {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.leftovers(false)
}

// leftovers looks at both folders of the store. The caller holds s.mu.
func (s *Store) leftovers(remove bool) []Leftover {
	return append(leftovers(s.dir, s.dir, s.owner, remove), leftovers(s.lastGoodDir(), s.state, s.owner, remove)...)
}
