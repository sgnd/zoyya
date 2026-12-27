package managed

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	} {
		if p, err := ParsePlace(ok, folder); err != nil || string(p) != ok {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "http://example.com/policy", "ftp://example.com/p", "https:///p", "https://user:pw@example.com/p",
		"https://example.com/p#x", "/tmp/policy", "/etc/zoyya/managed/../rules.toml", "/etc/zoyya/managed/sub/p",
		"policy", "/etc/zoyya/managed/p\n", strings.Repeat("a", 3000),
	} {
		_, err := ParsePlace(bad, folder)
		wantCode(t, err, out.CodeUsage)
	}
}

func writePolicy(t *testing.T, dir string, data []byte) Place {
	t.Helper()
	p := filepath.Join(dir, "policy")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return Place(p)
}

func TestFetchFile(t *testing.T) {
	dir := t.TempDir()
	f := Fetcher{Folder: dir}
	want := Sign(body("p1", 1, t0), newKey(t))
	p := writePolicy(t, dir, want)
	got, err := f.Fetch(context.Background(), p)
	if err != nil || string(got) != string(want) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}

	t.Run("a missing file", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), Place(filepath.Join(dir, "none")))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a link", func(t *testing.T) {
		l := filepath.Join(dir, "link")
		if err := os.Symlink(string(p), l); err != nil {
			t.Fatal(err)
		}
		_, err := f.Fetch(context.Background(), Place(l))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a file outside the folder", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), writePolicy(t, t.TempDir(), want))
		wantCode(t, err, out.CodeUsage)
	})
	t.Run("a large file is cut one byte past the bound", func(t *testing.T) {
		big := writePolicy(t, dir, make([]byte, 3*MaxPolicyBytes))
		got, err := f.Fetch(context.Background(), big)
		if err != nil || len(got) != MaxPolicyBytes+1 {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
		_, err = Parse(got)
		wantCode(t, err, out.ManagedInvalid)
	})
}

// tlsServer serves h over TLS and returns a fetcher whose client trusts it.
func tlsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, Fetcher) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, Fetcher{Client: NewClient(&tls.Config{RootCAs: roots})}
}

func TestFetchURL(t *testing.T) {
	want := Sign(body("p1", 1, t0), newKey(t))
	var hits int
	srv, f := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/policy":
			_, _ = w.Write(want)
		case "/to-http":
			http.Redirect(w, r, "http://"+r.Host+"/policy", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, 2*MaxPolicyBytes))
		case "/secret":
			http.Error(w, "the body of an error page", http.StatusForbidden)
		}
	})
	got, err := f.Fetch(context.Background(), Place(srv.URL+"/policy"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}

	t.Run("a redirect to http", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), Place(srv.URL+"/to-http"))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a redirect loop stops", func(t *testing.T) {
		hits = 0
		_, err := f.Fetch(context.Background(), Place(srv.URL+"/loop"))
		wantCode(t, err, out.ManagedUnreachable)
		if hits > maxRedirects+1 {
			t.Fatalf("%d requests", hits)
		}
	})
	t.Run("a large answer is cut one byte past the bound", func(t *testing.T) {
		got, err := f.Fetch(context.Background(), Place(srv.URL+"/big"))
		if err != nil || len(got) != MaxPolicyBytes+1 {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
	})
	t.Run("an error answer is not repeated", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), Place(srv.URL+"/secret?token=abc"))
		wantCode(t, err, out.ManagedUnreachable)
		if strings.Contains(err.Error(), "error page") || strings.Contains(err.Error(), "token") {
			t.Fatalf("the error repeats the answer or the query: %v", err)
		}
	})
	t.Run("a server the system does not trust", func(t *testing.T) {
		_, err := Fetcher{}.Fetch(context.Background(), Place(srv.URL+"/policy"))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a server that does not answer in time", func(t *testing.T) {
		slow, f := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		f.Client.Timeout = 50 * time.Millisecond
		_, err := f.Fetch(context.Background(), Place(slow.URL+"/policy"))
		wantCode(t, err, out.ManagedUnreachable)
	})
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
	down := unreachable("the policy at example.com did not answer")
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
