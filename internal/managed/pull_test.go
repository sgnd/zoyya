package managed

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

func TestParsePlace(t *testing.T) {
	folder := "/etc/zoyya/managed"
	for _, ok := range []string{
		"https://example.com/zoyya/policy",
		"https://example.com:8443/p?office=1",
		"/etc/zoyya/managed/policy",
		// A place of 2048 bytes, the bound.
		"https://example.com/" + strings.Repeat("a", 2048-len("https://example.com/")),
	} {
		if p, err := ParsePlace(ok, folder); err != nil || string(p) != ok {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "http://example.com/policy", "ftp://example.com/p", "https:///p", "https://user:pw@example.com/p",
		"https://example.com/p#x", "/tmp/policy", "/etc/zoyya/managed/../rules.toml", "/etc/zoyya/managed/sub/p",
		"policy", "/etc/zoyya/managed/p\n", strings.Repeat("a", 3000),
		"https://example.com/" + strings.Repeat("a", 2049-len("https://example.com/")),
	} {
		_, err := ParsePlace(bad, folder)
		wantCode(t, err, out.CodeUsage)
	}
}

func TestParseEnrol(t *testing.T) {
	a, b := newKey(t), newKey(t)
	folder := "/etc/zoyya/managed"
	enrol := func(place string, keys ...string) []byte {
		var q []string
		for _, k := range keys {
			q = append(q, fmt.Sprintf("%q", k))
		}
		return []byte(fmt.Sprintf("zoyya-enrol = 1\npolicy = %q\nadmin-keys = [%s]\n", place, strings.Join(q, ", ")))
	}
	e, err := ParseEnrol(enrol("https://example.com/p", a.Public().String(), b.Public().String()), folder)
	if err != nil || e.Place != "https://example.com/p" || len(e.Keys) != 2 {
		t.Fatalf("%+v %v", e, err)
	}
	// An enrol file of 64 KiB, the bound, is read.
	full := enrol("https://example.com/p", a.Public().String(), b.Public().String())
	full = append(full, '#')
	full = append(full, strings.Repeat("x", 64<<10-len(full)-1)...)
	full = append(full, '\n')
	if _, err := ParseEnrol(full, folder); len(full) != 64<<10 || err != nil {
		t.Fatalf("an enrol file of %d bytes: %v", len(full), err)
	}
	for name, c := range map[string]struct {
		data []byte
		code out.Code
	}{
		"one key":       {enrol("https://example.com/p", a.Public().String()), out.ManagedInvalid},
		"a private key": {enrol("https://example.com/p", a.Public().String(), b.Marshal()), out.ManagedInvalid},
		"a key twice":   {enrol("https://example.com/p", a.Public().String(), a.Public().String()), out.ManagedInvalid},
		"http":          {enrol("http://example.com/p", a.Public().String(), b.Public().String()), out.CodeUsage},
		"no word":       {[]byte("policy = \"https://example.com/p\"\n"), out.ManagedInvalid},
		"unknown key":   {append(enrol("https://example.com/p", a.Public().String(), b.Public().String()), "x = 1\n"...), out.ManagedInvalid},
		"not toml":      {[]byte("zoyya-enrol = = 1"), out.ManagedInvalid},
		"too large":     {make([]byte, MaxEnrolBytes+1), out.ManagedInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseEnrol(c.data, folder)
			wantCode(t, err, c.code)
			if strings.Contains(err.Error(), b.Marshal()) {
				t.Fatal("the error repeats the private key")
			}
		})
	}
}

func TestParseAdminKeys(t *testing.T) {
	ks := newKeys(t, 17)
	texts := make([]string, len(ks))
	for i, k := range ks {
		texts[i] = k.Public().String()
	}
	keys, err := ParseAdminKeys(texts[:16])
	if err != nil || len(keys) != 16 {
		t.Fatalf("16 keys, the most a device pins: %d keys, %v", len(keys), err)
	}
	for _, c := range []struct {
		name  string
		texts []string
		want  string
	}{
		{"seventeen keys", texts, "not 17"},
		{"a private key second", []string{texts[0], ks[1].Marshal()}, "admin key 2 is a private key"},
		{"a damaged key second", []string{texts[0], texts[1][:60]}, "admin key 2: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseAdminKeys(c.texts)
			wantMessage(t, err, out.ManagedInvalid, c.want)
		})
	}
}

// fetchOf answers each pull with the next of its answers.
func fetchOf(answers ...any) FetchFunc {
	return func(context.Context, Place) ([]byte, error) {
		a := answers[0]
		answers = answers[1:]
		if err, ok := a.(error); ok {
			return nil, err
		}
		return a.([]byte), nil
	}
}

func TestPull(t *testing.T) {
	a, b := newKey(t), newKey(t)
	d := linked(t, a, b)
	d = d.WithLink(Linked{Place: "https://example.com/p", Ownership: OwnershipCompany, At: t0})
	now := clock()
	down := Unreachable("the policy at example.com did not answer")
	v2 := Sign(body("p2", 2, t0.Add(time.Hour)), a)
	forged := Sign(body("p3", 3, t0.Add(2*time.Hour)), newKey(t))
	old := Sign(body("p0", 1, t0.Add(-time.Hour)), a)

	// The source is down: the held policy stays, the fetch is recorded, the
	// last good fetch is not moved.
	got, changed, err := Pull(context.Background(), d, fetchOf(down), now)
	wantCode(t, err, out.ManagedUnreachable)
	if changed || got.Policy().Version != 1 || !got.Linked().Fetched.Equal(now) || !got.Linked().Good.IsZero() ||
		!strings.Contains(got.Linked().Result, "MANAGED_UNREACHABLE") {
		t.Fatalf("down: %+v changed %v", got.Linked(), changed)
	}

	// The same file: unchanged, a good fetch.
	got, changed, err = Pull(context.Background(), got, fetchOf(d.Policy().Raw()), now)
	if err != nil || changed || !got.Linked().Good.Equal(now) || got.Linked().Result != "unchanged: version 1" {
		t.Fatalf("unchanged: %+v %v", got.Linked(), err)
	}

	// A forged file and a rolled-back one are refused before any use.
	for _, c := range []struct {
		data []byte
		code out.Code
	}{{forged, out.ManagedInvalid}, {old, out.ManagedOutdated}} {
		next, changed, err := Pull(context.Background(), got, fetchOf(c.data), now)
		wantCode(t, err, c.code)
		if changed || next.Policy().Version != 1 {
			t.Fatalf("%s: version %d changed %v", c.code, next.Policy().Version, changed)
		}
	}

	// A newer signed file applies and keeps the link.
	got, changed, err = Pull(context.Background(), got, fetchOf(v2), now)
	if err != nil || !changed || got.Policy().Version != 2 || got.Linked().Place != "https://example.com/p" ||
		got.Linked().Result != "applied version 2" {
		t.Fatalf("applied: %+v %v", got.Linked(), err)
	}

	t.Run("no place", func(t *testing.T) {
		_, _, err := Pull(context.Background(), linked(t, a, b), fetchOf(v2), now)
		wantCode(t, err, out.ManagedUnreachable)
	})
}

func TestStale(t *testing.T) {
	a, b := newKey(t), newKey(t)
	d := linked(t, a, b).WithLink(Linked{Ownership: OwnershipCompany, At: t0})
	if d.Stale(t0.Add(StaleAfter)) || !d.Stale(t0.Add(StaleAfter+time.Second)) {
		t.Fatal("staleness from the link time")
	}
	// A daily pull, stale after seven days.
	if d.Stale(t0.Add(7*24*time.Hour)) || !d.Stale(t0.Add(7*24*time.Hour+time.Second)) {
		t.Fatal("staleness is not seven days of daily pulls")
	}
	l := d.Linked()
	l.Good = t0.Add(5 * 24 * time.Hour)
	d = d.WithLink(l)
	if d.Stale(t0.Add(StaleAfter + time.Hour)) {
		t.Fatal("a good fetch did not reset the staleness")
	}
	if !d.Stale(t0.Add(-time.Second)) {
		t.Fatal("a clock before the floor is not stale")
	}
}

func TestStateKeepsTheLinkAndRemoves(t *testing.T) {
	a, b := newKey(t), newKey(t)
	dir, owner := stateDir(t), uint32(os.Getuid())
	l := Linked{Place: "https://example.com/p", Ownership: OwnershipPersonal, At: t0, Fetched: t0, Good: t0, Result: "applied version 1"}
	if err := Save(dir, owner, linked(t, a, b).WithLink(l)); err != nil {
		t.Fatal(err)
	}
	back, err := Load(dir, owner)
	if err != nil || back.Linked() != l {
		t.Fatalf("%+v %v", back.Linked(), err)
	}
	if err := Remove(dir, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after remove: %v", err)
	}
	if err := Remove(dir, owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second remove: %v", err)
	}
}
