// Package fetch reads a managed policy from its place: a file in the
// machine's policy folder, or an https URL. Only zoyyad imports it, so the
// command line links no HTTP client. It only reads: the caller checks the
// signature (managed.Link, Device.Apply) before anything of it is used.
package fetch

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
	"runtime"
	"time"

	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/trust"
)

// The bounds of one fetch.
const (
	Timeout        = 30 * time.Second // the whole fetch of a URL, the body too
	MaxRedirects   = 3
	maxHeaderBytes = 64 << 10
)

// Fetcher reads a policy from its place.
type Fetcher struct {
	Folder string       // the machine's policy folder
	Owner  uint32       // the account besides root that may own it; zoyyad: 0
	Client *http.Client // nil: NewClient(nil)
}

// NewClient is the client of a URL fetch: https only, also after a
// redirect, at most MaxRedirects of them, TLS 1.2 or newer, no proxy, and
// Timeout for the whole fetch. tlsCfg nil: the system's roots.
func NewClient(tlsCfg *tls.Config) *http.Client {
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	tlsCfg = tlsCfg.Clone()
	tlsCfg.MinVersion = tls.VersionTLS12
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			TLSClientConfig:        tlsCfg,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  20 * time.Second,
			MaxResponseHeaderBytes: maxHeaderBytes,
			ForceAttemptHTTP2:      true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("more than %d redirects", MaxRedirects)
			}
			if req.URL.Scheme != "https" {
				return errors.New("a redirect leaves https")
			}
			return nil
		},
	}
}

var defaultClient = NewClient(nil)

// Fetch reads the policy at p: at most managed.MaxPolicyBytes+1 bytes, so
// that a larger file fails managed.Parse's bound. A place that cannot be
// read gives MANAGED_UNREACHABLE. Its text never holds what the place said,
// and a URL is named only by its host.
func (f Fetcher) Fetch(ctx context.Context, p managed.Place) ([]byte, error) {
	if _, err := managed.ParsePlace(string(p), f.Folder); err != nil {
		return nil, err
	}
	if !p.IsURL() {
		return f.readFile(string(p))
	}
	c := f.Client
	if c == nil {
		c = defaultClient
	}
	u, _ := url.Parse(string(p))
	if c.Timeout > 0 {
		// The client's own bound can end a body read with a clean EOF; a
		// context of the same length lets the read below tell the two apart.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, string(p), nil)
	if err != nil {
		return nil, managed.Unreachable("the policy URL cannot be asked")
	}
	req.Header.Set("Accept", "application/octet-stream, text/plain")
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, managed.Unreachable("the policy at %s did not answer: %.200s", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, managed.Unreachable("the policy at %s answered %d, not 200", u.Host, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, managed.MaxPolicyBytes+1))
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, managed.Unreachable("the policy at %s broke off: %.200s", u.Host, err)
	}
	return b, nil
}

// readFile reads a regular file that is not a link, bounded, from a policy
// folder only root (or Owner) can change.
func (f Fetcher) readFile(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	facts, err := folderOf(dir)
	if err != nil {
		return nil, managed.Unreachable("the policy folder %s cannot be read", dir)
	}
	if why := trust.Above(facts, f.Owner, trust.SystemGroups(runtime.GOOS)); why != "" {
		return nil, managed.Unreachable("the policy folder %s %s", dir, why)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, managed.Unreachable("the policy file %s cannot be read", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, managed.Unreachable("the policy file %s is not a plain file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, managed.Unreachable("the policy file %s cannot be read", path)
	}
	defer file.Close()
	if now, err := file.Stat(); err != nil || !os.SameFile(fi, now) {
		return nil, managed.Unreachable("the policy file %s changed while it was opened", path)
	}
	b, err := io.ReadAll(io.LimitReader(file, managed.MaxPolicyBytes+1))
	if err != nil {
		return nil, managed.Unreachable("the policy file %s cannot be read", path)
	}
	return b, nil
}
