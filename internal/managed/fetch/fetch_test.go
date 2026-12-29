//go:build unix

package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/out"
)

var policy = []byte("zoyya-policy 1\nsignature x\n\nid = \"p1\"\n")

func wantCode(t *testing.T, err error, c out.Code) {
	t.Helper()
	var e *out.Error
	if !errors.As(err, &e) || e.Code != string(c) {
		t.Fatalf("err %v, want %s", err, c)
	}
}

// policyFolder is a policy folder only this account can change.
func policyFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "managed")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePolicy(t *testing.T, dir string, data []byte) managed.Place {
	t.Helper()
	p := filepath.Join(dir, "policy")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return managed.Place(p)
}

// The bounds of a URL fetch: 30 seconds for the whole fetch, 10 for the TLS
// handshake, 20 for the headers.
func TestNewClient(t *testing.T) {
	c := NewClient(nil)
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.Transport)
	}
	if c.Timeout != 30*time.Second || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 20*time.Second {
		t.Fatalf("timeouts: whole %v, handshake %v, headers %v", c.Timeout, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("proxy set or TLS below 1.2: %v", tr.TLSClientConfig.MinVersion)
	}
}

// answer is a transport that answers 200 with body, whatever is asked.
type answer func(*http.Request) io.ReadCloser

func (a answer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: a(r), Request: r, Header: http.Header{}}, nil
}

// cutBody gives its text, then ends cleanly once the request's context is
// done: a body cut by a time bound that looks whole.
type cutBody struct {
	r    *http.Request
	text []byte
}

func (b *cutBody) Read(p []byte) (int, error) {
	if len(b.text) > 0 {
		n := copy(p, b.text)
		b.text = b.text[n:]
		return n, nil
	}
	<-b.r.Context().Done()
	return 0, io.EOF
}

func (b *cutBody) Close() error { return nil }

func TestFetchURLTimeBoundOfTheClient(t *testing.T) {
	place := managed.Place("https://policy.example/p")
	t.Run("a client without a time bound reads the whole answer", func(t *testing.T) {
		c := &http.Client{Transport: answer(func(*http.Request) io.ReadCloser { return io.NopCloser(strings.NewReader(string(policy))) })}
		got, err := Fetcher{Client: c}.Fetch(context.Background(), place)
		if err != nil || string(got) != string(policy) {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("an answer cut by the bound is refused, not read as whole", func(t *testing.T) {
		c := &http.Client{Timeout: 100 * time.Millisecond,
			Transport: answer(func(r *http.Request) io.ReadCloser { return &cutBody{r: r, text: policy[:10]} })}
		got, err := Fetcher{Client: c}.Fetch(context.Background(), place)
		if err == nil {
			t.Fatalf("got %q and no error", got)
		}
		wantCode(t, err, out.ManagedUnreachable)
		if !strings.Contains(err.Error(), "broke off") {
			t.Fatalf("err %v, want the answer to have broken off", err)
		}
	})
}

func TestFetchFile(t *testing.T) {
	dir := policyFolder(t)
	f := Fetcher{Folder: dir, Owner: uint32(os.Getuid())}
	p := writePolicy(t, dir, policy)
	got, err := f.Fetch(context.Background(), p)
	if err != nil || string(got) != string(policy) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}

	t.Run("a missing file", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), managed.Place(filepath.Join(dir, "none")))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a link", func(t *testing.T) {
		l := filepath.Join(dir, "link")
		if err := os.Symlink(string(p), l); err != nil {
			t.Fatal(err)
		}
		_, err := f.Fetch(context.Background(), managed.Place(l))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a file outside the folder", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), writePolicy(t, t.TempDir(), policy))
		wantCode(t, err, out.CodeUsage)
	})
	t.Run("a large file is cut one byte past the bound", func(t *testing.T) {
		big := writePolicy(t, dir, make([]byte, 3*managed.MaxPolicyBytes))
		got, err := f.Fetch(context.Background(), big)
		if err != nil || len(got) != managed.MaxPolicyBytes+1 {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
		_, err = managed.Parse(got)
		wantCode(t, err, out.ManagedInvalid)
	})
	writePolicy(t, dir, policy)
	t.Run("a folder every account can write", func(t *testing.T) {
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o755)
		_, err := f.Fetch(context.Background(), p)
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a folder of another account", func(t *testing.T) {
		_, err := Fetcher{Folder: dir, Owner: uint32(os.Getuid()) + 1}.Fetch(context.Background(), p)
		if os.Getuid() == 0 {
			if err != nil {
				t.Fatal(err) // root owns it: trusted
			}
			return
		}
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a folder that is a link", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "managed")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		_, err := Fetcher{Folder: link, Owner: uint32(os.Getuid())}.Fetch(context.Background(), managed.Place(filepath.Join(link, "policy")))
		wantCode(t, err, out.ManagedUnreachable)
	})
}

// tlsServer serves h over TLS and returns a client that trusts it.
func tlsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, roots
}

func TestFetchURL(t *testing.T) {
	var hits int
	srv, roots := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/policy":
			_, _ = w.Write(policy)
		case "/to-http":
			http.Redirect(w, r, "http://"+r.Host+"/policy", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, 2*managed.MaxPolicyBytes))
		case "/secret":
			http.Error(w, "the body of an error page", http.StatusForbidden)
		}
	})
	f := Fetcher{Client: NewClient(&tls.Config{RootCAs: roots})}
	got, err := f.Fetch(context.Background(), managed.Place(srv.URL+"/policy"))
	if err != nil || string(got) != string(policy) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}

	t.Run("a redirect to http", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), managed.Place(srv.URL+"/to-http"))
		wantCode(t, err, out.ManagedUnreachable)
	})
	t.Run("a redirect loop stops", func(t *testing.T) {
		hits = 0
		_, err := f.Fetch(context.Background(), managed.Place(srv.URL+"/loop"))
		wantCode(t, err, out.ManagedUnreachable)
		if hits > MaxRedirects+1 {
			t.Fatalf("%d requests", hits)
		}
	})
	t.Run("a large answer is cut one byte past the bound", func(t *testing.T) {
		got, err := f.Fetch(context.Background(), managed.Place(srv.URL+"/big"))
		if err != nil || len(got) != managed.MaxPolicyBytes+1 {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
	})
	t.Run("an error answer is not repeated", func(t *testing.T) {
		_, err := f.Fetch(context.Background(), managed.Place(srv.URL+"/secret?token=abc"))
		wantCode(t, err, out.ManagedUnreachable)
		if strings.Contains(err.Error(), "error page") || strings.Contains(err.Error(), "token") {
			t.Fatalf("the error repeats the answer or the query: %v", err)
		}
	})
	t.Run("a server the system does not trust", func(t *testing.T) {
		_, err := Fetcher{}.Fetch(context.Background(), managed.Place(srv.URL+"/policy"))
		wantCode(t, err, out.ManagedUnreachable)
	})
}

// Headers that never come, and a body that trickles: the whole fetch ends
// at the client's time bound either way.
func TestFetchTimeBound(t *testing.T) {
	srv, roots := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/silent" {
			<-r.Context().Done()
			return
		}
		fl := w.(http.Flusher)
		for {
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			fl.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
	c := NewClient(&tls.Config{RootCAs: roots})
	c.Timeout = 200 * time.Millisecond
	f := Fetcher{Client: c}
	for _, path := range []string{"/silent", "/drip"} {
		start := time.Now()
		b, err := f.Fetch(context.Background(), managed.Place(srv.URL+path))
		if err == nil {
			t.Fatalf("%s: got %d bytes and no error, want MANAGED_UNREACHABLE", path, len(b))
		}
		wantCode(t, err, out.ManagedUnreachable)
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s took %v", path, d)
		}
	}
}

// A redirect from one https host to another passes, and a bounce between
// two hosts stops at the bound like any other.
func TestFetchRedirectBetweenHosts(t *testing.T) {
	var hops int
	var a, b *httptest.Server
	b, roots := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		hops++
		if r.URL.Path == "/policy" {
			_, _ = w.Write(policy)
			return
		}
		http.Redirect(w, r, a.URL+"/bounce", http.StatusFound)
	})
	a, rootsA := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		hops++
		if r.URL.Path == "/start" {
			http.Redirect(w, r, b.URL+"/policy", http.StatusFound)
			return
		}
		http.Redirect(w, r, b.URL+"/bounce", http.StatusFound)
	})
	roots.AddCert(a.Certificate())
	_ = rootsA
	f := Fetcher{Client: NewClient(&tls.Config{RootCAs: roots})}
	got, err := f.Fetch(context.Background(), managed.Place(a.URL+"/start"))
	if err != nil || string(got) != string(policy) || hops != 2 {
		t.Fatalf("got %q, %v after %d hops", got, err, hops)
	}
	hops = 0
	_, err = f.Fetch(context.Background(), managed.Place(a.URL+"/bounce"))
	wantCode(t, err, out.ManagedUnreachable)
	if hops != MaxRedirects+1 {
		t.Fatalf("%d requests, want %d", hops, MaxRedirects+1)
	}
}
