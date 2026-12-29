package managed

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/out"
)

func linked(t *testing.T, a, b *PrivateKey, extra ...string) *Device {
	t.Helper()
	d, err := Link(Sign(body("p1", 1, t0, extra...), a), pins(a, b))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLink(t *testing.T) {
	a, b := newKey(t), newKey(t)
	d := linked(t, a, b)
	if d.Policy().Version != 1 || !d.Floor().Equal(t0) {
		t.Fatalf("version %d floor %v", d.Policy().Version, d.Floor())
	}

	t.Run("fewer than two keys", func(t *testing.T) {
		_, err := Link(Sign(body("p1", 1, t0), a), pins(a))
		wantCode(t, err, out.ManagedInvalid)
	})
	t.Run("the same key twice", func(t *testing.T) {
		_, err := Link(Sign(body("p1", 1, t0), a), pins(a, a))
		wantCode(t, err, out.ManagedInvalid)
	})
	t.Run("sixteen keys, the most a device pins", func(t *testing.T) {
		ks := newKeys(t, 17)
		d, err := Link(Sign(body("p1", 1, t0), ks[0]), pins(ks[:16]...))
		if err != nil || len(d.Keys()) != 16 {
			t.Fatalf("16 keys: %v", err)
		}
		_, err = Link(Sign(body("p1", 1, t0), ks[0]), pins(ks...))
		wantMessage(t, err, out.ManagedInvalid, "not 17")
	})
	t.Run("a policy no given key signed", func(t *testing.T) {
		_, err := Link(Sign(body("p1", 1, t0), newKey(t)), pins(a, b))
		wantCode(t, err, out.ManagedInvalid)
	})
	t.Run("a policy whose keys differ, signed once", func(t *testing.T) {
		_, err := Link(Sign(body("p1", 1, t0, keysSection(a, newKey(t))), a), pins(a, b))
		wantCode(t, err, out.ManagedInvalid)
	})
}

func TestApplyVersionAndFloor(t *testing.T) {
	a, b := newKey(t), newKey(t)
	d := linked(t, a, b)

	next, err := d.Apply(Sign(body("p2", 2, t0.Add(time.Hour)), b))
	if err != nil {
		t.Fatal(err)
	}
	if next.Policy().Version != 2 || !next.Floor().Equal(t0.Add(time.Hour)) {
		t.Fatalf("version %d floor %v", next.Policy().Version, next.Floor())
	}
	if d.Policy().Version != 1 {
		t.Fatal("Apply changed the device it was called on")
	}

	cases := []struct {
		name string
		data []byte
		code out.Code
	}{
		{"the same version", Sign(body("p3", 2, t0.Add(2*time.Hour)), a), out.ManagedOutdated},
		{"a lower version", Sign(body("p3", 1, t0.Add(2*time.Hour)), a), out.ManagedOutdated},
		{"a higher version issued before the floor", Sign(body("p3", 3, t0), a), out.ManagedOutdated},
		{"not signed by a pinned key", Sign(body("p3", 3, t0.Add(2*time.Hour)), newKey(t)), out.ManagedInvalid},
		{"not a policy", []byte("hello"), out.ManagedInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := next.Apply(tc.data)
			wantCode(t, err, tc.code)
			if got != nil {
				t.Fatal("a refused policy gave a device")
			}
		})
	}

	t.Run("the same issued-at with a higher version", func(t *testing.T) {
		if _, err := next.Apply(Sign(body("p3", 3, t0.Add(time.Hour)), a)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestKeyRotation(t *testing.T) {
	a, b, c, d := newKey(t), newKey(t), newKey(t), newKey(t)
	dev := linked(t, a, b)

	t.Run("one stolen key cannot swap the set", func(t *testing.T) {
		_, err := dev.Apply(Sign(body("p2", 2, t0, keysSection(c, d)), a, c, d))
		wantCode(t, err, out.ManagedInvalid)
	})

	rotated, err := dev.Apply(Sign(body("p2", 2, t0, keysSection(b, c)), a, b))
	if err != nil {
		t.Fatal(err)
	}
	if got := fingerprints(rotated.Keys()); !slices.Equal(got, fingerprints(pins(b, c))) {
		t.Fatal("the pinned keys are not the new set")
	}
	t.Run("the removed key is refused from then on", func(t *testing.T) {
		_, err := rotated.Apply(Sign(body("p3", 3, t0), a))
		wantCode(t, err, out.ManagedInvalid)
	})
	t.Run("a new key signs", func(t *testing.T) {
		if _, err := rotated.Apply(Sign(body("p3", 3, t0), c)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a later policy without keys keeps the set", func(t *testing.T) {
		next, err := rotated.Apply(Sign(body("p3", 3, t0), b))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(fingerprints(next.Keys()), fingerprints(pins(b, c))) {
			t.Fatal("the pinned keys changed")
		}
	})
}

func TestIssuedAtInTheFuture(t *testing.T) {
	a, b := newKey(t), newKey(t)
	now := clock()
	if _, err := Link(Sign(body("p1", 1, now.Add(maxSkew+time.Minute)), a), pins(a, b)); err == nil {
		t.Fatal("Link took a policy issued in the future")
	} else {
		wantCode(t, err, out.ManagedInvalid)
	}
	dev := linked(t, a, b)
	if _, err := dev.Apply(Sign(body("p2", 2, now.Add(maxSkew+time.Minute)), a)); err == nil {
		t.Fatal("Apply took a policy issued in the future")
	} else {
		wantCode(t, err, out.ManagedInvalid)
	}
	if _, err := dev.Apply(Sign(body("p2", 2, now.Add(maxSkew-time.Minute)), a)); err != nil {
		t.Fatalf("a policy inside the skew: %v", err)
	}
	// The skew is ten minutes.
	if _, err := Link(Sign(body("p1", 1, now.Add(9*time.Minute)), a), pins(a, b)); err != nil {
		t.Fatalf("a policy issued nine minutes ahead: %v", err)
	}
	_, err := Link(Sign(body("p1", 1, now.Add(11*time.Minute)), a), pins(a, b))
	wantMessage(t, err, out.ManagedInvalid, "after this device's clock")
}

func TestLoadRefusesAKeyTwice(t *testing.T) {
	a, b := newKey(t), newKey(t)
	dir, owner := stateDir(t), uint32(os.Getuid())
	if err := Save(dir, owner, linked(t, a, b)); err != nil {
		t.Fatal(err)
	}
	s := stateJSON{Keys: []string{a.Public().String(), a.Public().String()}, Policy: string(Sign(body("p1", 1, t0), a)), Floor: t0}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WritePrivate(dir, StateFile, raw, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, owner); err == nil {
		t.Fatal("Load took a key pinned twice")
	}
}

func TestExpired(t *testing.T) {
	a, b := newKey(t), newKey(t)
	cases := []struct {
		name   string
		maxAge string
		now    time.Time
		want   bool
	}{
		{"no limit, years later", "", t0.Add(5 * 365 * 24 * time.Hour), false},
		{"inside the limit", `policy-max-age = "30d"`, t0.Add(29 * 24 * time.Hour), false},
		{"at the limit", `policy-max-age = "30d"`, t0.Add(30 * 24 * time.Hour), false},
		{"past the limit", `policy-max-age = "30d"`, t0.Add(31 * 24 * time.Hour), true},
		{"a clock set back before the floor, no limit", "", t0.Add(-time.Hour), true},
		{"a clock set back before the floor, with a limit", `policy-max-age = "30d"`, t0.Add(-time.Hour), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var extra []string
			if tc.maxAge != "" {
				extra = append(extra, tc.maxAge)
			}
			if got := linked(t, a, b, extra...).Expired(tc.now); got != tc.want {
				t.Fatalf("Expired %v, want %v", got, tc.want)
			}
		})
	}
}

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestStateRoundTrip(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	dir, owner := stateDir(t), uint32(os.Getuid())

	if _, err := Load(dir, owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no state: err %v, want not exist", err)
	}
	d := linked(t, a, b, "[rules]\nmode = \"ask\"")
	// A rotation, so the held policy is signed by keys that are no longer
	// pinned: Load must keep it.
	d, err := d.Apply(Sign(body("p2", 2, t0.Add(time.Hour), keysSection(b, c), "[rules]\nmode = \"silent-deny\""), a, b))
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, owner, d); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file %v %v, want mode 0600", fi, err)
	}
	back, err := Load(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	if back.Policy().Version != 2 || !back.Floor().Equal(t0.Add(time.Hour)) ||
		!slices.Equal(fingerprints(back.Keys()), fingerprints(pins(b, c))) || back.Managed().Rules.Mode != "silent-deny" {
		t.Fatalf("read back %+v", back)
	}

	t.Run("a state other accounts can read is refused", func(t *testing.T) {
		p := filepath.Join(dir, StateFile)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(p, 0o600)
		if _, err := Load(dir, owner); !errors.Is(err, config.ErrUntrusted) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("sixteen pinned keys are read back", func(t *testing.T) {
		ks := newKeys(t, 16)
		d, err := Link(Sign(body("p1", 1, t0), ks[0]), pins(ks...))
		if err != nil {
			t.Fatal(err)
		}
		dir := stateDir(t)
		if err := Save(dir, owner, d); err != nil {
			t.Fatal(err)
		}
		if back, err := Load(dir, owner); err != nil || len(back.Keys()) != 16 {
			t.Fatalf("load: %v", err)
		}
	})
	t.Run("a damaged key is named by its place", func(t *testing.T) {
		bad := stateDir(t)
		s := stateJSON{Keys: []string{a.Public().String(), "x"}, Policy: string(Sign(body("p1", 1, t0), a)), Floor: t0,
			Link: Linked{Ownership: OwnershipCompany}}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.WritePrivate(bad, StateFile, raw, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bad, owner); err == nil || !strings.HasPrefix(err.Error(), StateFile+": key 2: ") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("a damaged state is refused", func(t *testing.T) {
		bad := stateDir(t)
		if err := config.WritePrivate(bad, StateFile, []byte(`{"keys":[],"policy":"x"}`), owner); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bad, owner); err == nil {
			t.Fatal("a damaged state was read")
		}
	})
}
