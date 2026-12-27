package managed

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/zoyya/internal/out"
)

// Place is where a new policy comes from: a file directly in the machine's
// policy folder, or an https URL. Once linked, the held policy lives in the
// managed state; a place only offers the next one.
type Place string

// Folder is the machine's policy folder below the config folder. Only root
// writes there; a person's own folders are never a policy place.
const Folder = "managed"

// The bounds of one fetch.
const (
	FetchTimeout   = 30 * time.Second // the whole fetch of a URL
	maxRedirects   = 3
	maxPlaceBytes  = 2048
	maxHeaderBytes = 64 << 10
)

const hintPlace = "give a file in the machine's policy folder, or an https URL"

// ParsePlace checks the text of --policy, or of the place in an enrol file.
// folder is the machine's policy folder (the config folder joined with
// Folder). A URL must be https, with a host and no user or password in it;
// a path must name a file directly in folder.
func ParsePlace(s, folder string) (Place, error) {
	if s == "" || len(s) > maxPlaceBytes || strings.ContainsFunc(s, unicode.IsControl) {
		return "", out.Errf(out.CodeUsage, hintPlace, "the policy place is empty, too long, or holds a control character")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		switch {
		case err != nil:
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy place is not a URL")
		case u.Scheme != "https":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must use https, not %.10q", u.Scheme)
		case u.Host == "" || u.Hostname() == "":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL has no host")
		case u.User != nil:
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must not hold a user or password")
		case u.Fragment != "":
			return "", out.Errf(out.CodeUsage, hintPlace, "the policy URL must not end in a #fragment")
		}
		return Place(s), nil
	}
	if !filepath.IsAbs(s) || filepath.Clean(s) != s || filepath.Dir(s) != filepath.Clean(folder) {
		return "", out.Errf(out.CodeUsage, hintPlace, "a policy file must be directly in %s", folder)
	}
	return Place(s), nil
}

// IsURL reports whether p is a URL; otherwise it is a file.
func (p Place) IsURL() bool { return strings.HasPrefix(string(p), "https://") }

// Fetcher reads a policy from its place. It only reads: the caller checks
// the signature (Link, Device.Apply) before anything of it is used.
type Fetcher struct {
	Folder string       // the machine's policy folder
	Client *http.Client // nil: NewClient(nil)
}

// NewClient is the client of a URL fetch: https only, also after a
// redirect, at most maxRedirects of them, TLS 1.2 or newer, no proxy, and
// FetchTimeout for the whole fetch. tlsCfg nil: the system's roots.
func NewClient(tlsCfg *tls.Config) *http.Client {
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	tlsCfg = tlsCfg.Clone()
	tlsCfg.MinVersion = tls.VersionTLS12
	return &http.Client{
		Timeout: FetchTimeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			TLSClientConfig:        tlsCfg,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  20 * time.Second,
			MaxResponseHeaderBytes: maxHeaderBytes,
			ForceAttemptHTTP2:      true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("more than %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "https" {
				return errors.New("a redirect leaves https")
			}
			return nil
		},
	}
}

var defaultClient = NewClient(nil)

const hintUnreachable = "the held policy stays in force; run `zoyya service management status` to see the last fetch"

func unreachable(format string, a ...any) *out.Error {
	return out.Errf(out.ManagedUnreachable, hintUnreachable, format, a...)
}

// Fetch reads the policy at p: at most MaxPolicyBytes+1 bytes, so that a
// larger file fails Parse's bound. A place that cannot be read gives
// MANAGED_UNREACHABLE. Its text never holds what the place said, and a URL
// is named only by its host.
func (f Fetcher) Fetch(ctx context.Context, p Place) ([]byte, error) {
	if _, err := ParsePlace(string(p), f.Folder); err != nil {
		return nil, err
	}
	if !p.IsURL() {
		return readPlaceFile(string(p))
	}
	c := f.Client
	if c == nil {
		c = defaultClient
	}
	u, _ := url.Parse(string(p))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, string(p), nil)
	if err != nil {
		return nil, unreachable("the policy URL cannot be asked")
	}
	req.Header.Set("Accept", "application/octet-stream, text/plain")
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, unreachable("the policy at %s did not answer: %.200s", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, unreachable("the policy at %s answered %d, not 200", u.Host, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxPolicyBytes+1))
	if err != nil {
		return nil, unreachable("the policy at %s broke off: %.200s", u.Host, err)
	}
	return b, nil
}

// readPlaceFile reads a regular file that is not a link, bounded.
func readPlaceFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, unreachable("the policy file %s cannot be read", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, unreachable("the policy file %s is not a plain file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, unreachable("the policy file %s cannot be read", path)
	}
	defer f.Close()
	if now, err := f.Stat(); err != nil || !os.SameFile(fi, now) {
		return nil, unreachable("the policy file %s changed while it was opened", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		return nil, unreachable("the policy file %s cannot be read", path)
	}
	return b, nil
}
