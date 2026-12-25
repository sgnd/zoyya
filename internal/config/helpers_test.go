//go:build linux || darwin

package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowFactor scales a bound on the time of a read: 1, or 10 under the race
// detector (race_test.go). `make gate` and CI run every test with -race, so
// a gate run always checks the bound times 10; the bound as written runs
// only in a plain `go test`.
var slowFactor time.Duration = 1

// fixture is a config folder and a state folder in a fresh temporary folder,
// owned by the account that runs the test.
type fixture struct {
	t     *testing.T
	paths Paths
	owner uint32
	log   *recorder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	return &fixture{t: t, owner: uint32(os.Getuid()), log: &recorder{},
		paths: Paths{Dir: filepath.Join(base, "etc"), State: filepath.Join(base, "state")}}
}

// recorder keeps the changes a store hands to Options.Record, or refuses
// them with err.
type recorder struct {
	mu      sync.Mutex
	changes []Change
	err     error
	// seen is called with each change before it is kept: a test looks at
	// what is in force while the row is written.
	seen func(Change)
}

func (r *recorder) record(_ context.Context, c Change) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen != nil {
		r.seen(c)
	}
	if r.err != nil {
		return r.err
	}
	r.changes = append(r.changes, c)
	return nil
}

func (r *recorder) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// take returns the changes kept since the last take.
func (r *recorder) take() []Change {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.changes
	r.changes = nil
	return c
}

func (f *fixture) open(opts ...func(*Options)) *Store {
	f.t.Helper()
	o := Options{Paths: f.paths, Owner: f.owner, Record: f.log.record}
	for _, fn := range opts {
		fn(&o)
	}
	s, err := New(context.Background(), o)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// put writes a file in the config folder as a hand edit, mode 0644 whatever
// the umask, making the folder when it is missing.
func (f *fixture) put(name, content string) {
	f.t.Helper()
	putFile(f.t, filepath.Join(f.paths.Dir, name), content)
}

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) read(name string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.paths.Dir, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// state returns the state of name in the snapshot, failing when it is missing.
func state(t *testing.T, s *Snapshot, name string) FileState {
	t.Helper()
	fs, ok := s.File(name)
	if !ok {
		t.Fatalf("no state for %s", name)
	}
	return fs
}

func problemsHave(fs FileState, sub string) bool {
	for _, p := range fs.Problems {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

const denyCurl = `mode = "silent-deny"

[[rule]]
id = "deny-curl"
program = "/usr/bin/curl"
action = "deny"
`

const allowCurl = `mode = "silent-deny"

[[rule]]
id = "deny-curl"
program = "/usr/bin/curl"
action = "deny"

[[rule]]
id = "allow-curl"
program = "/usr/bin/curl"
host = "example.com"
action = "allow"
`
