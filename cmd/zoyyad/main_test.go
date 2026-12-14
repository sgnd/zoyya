//go:build linux || darwin

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/store"
)

func TestZoyyadAnswersStatus(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	ln, srv, _, err := listen(context.Background(), path, storeOptions(dir), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o755&^umask(t) {
		t.Fatalf("socket folder: %v %v", fi, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	c, err := transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	req := api.Request{API: api.Version, ID: api.NewID(), Command: "status"}
	resp, err := api.Exchange(dctx, c, req)
	_ = c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ID != req.ID || resp.Meta.Version != version {
		t.Fatalf("answer %+v", resp)
	}
	data, _ := resp.Data.(map[string]any)
	if data["service"] != "running" {
		t.Fatalf("data %v", resp.Data)
	}
	// No process-tree check is wired, so the caller counts as an agent.
	if caller, _ := data["caller"].(map[string]any); caller["kind"] != "agent" {
		t.Fatalf("caller %v; want an agent", data["caller"])
	}

	c, err = transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	req = api.Request{API: api.Version, ID: api.NewID(), Command: "config show"}
	resp, err = api.Exchange(dctx, c, req)
	_ = c.Close()
	if err != nil || !resp.OK {
		t.Fatalf("config show: %+v %v", resp, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("zoyyad did not stop")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the socket is left after the stop: %v", err)
	}
}

func TestZoyyadRefusesAFolderOthersCanWrite(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if ln, _, _, err := listen(context.Background(), filepath.Join(dir, "zoyyad.sock"), storeOptions(dir), nil, nil); err == nil {
		_ = ln.Close()
		t.Fatal("zoyyad started in a folder every account can write")
	}
}

func TestZoyyadRunStopsTheStoreWithTheService(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), storeOptions(dir)) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after its context ended")
	}
	// run opened the log in the state folder, which it made private.
	for p, mode := range map[string]os.FileMode{
		filepath.Join(dir, "state"):             0o700,
		filepath.Join(dir, "state", "zoyya.db"): 0o600,
	} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v; want mode %04o", p, fi, err, mode)
		}
	}
}

// After a first run, deleting the last good copies must not let a hand edit
// apply whole: the log shows zoyyad ran before, so the base is the strictest.
func TestZoyyadJudgesAMissingCopyAfterAnEarlierRunAsUnusable(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")
	opts := storeOptions(dir)
	serveOnce(t, path, opts, func(context.Context, net.Conn) {})

	if err := os.RemoveAll(filepath.Join(dir, "state", config.LastGoodDir)); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "etc", config.RulesFile)
	loose := "mode = \"silent-allow\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"allow\"\n"
	if err := os.MkdirAll(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(rulesPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte(loose), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rulesPath, 0o644); err != nil {
		t.Fatal(err)
	}
	serveOnce(t, path, opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "config show"})
		if err != nil || !resp.OK {
			t.Fatalf("config show: %+v %v", resp, err)
		}
		b, _ := json.Marshal(resp.Data)
		var data config.ShowData
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		var rulesSeen, modeSeen bool
		for _, f := range data.Files {
			if f.Name == config.RulesFile {
				rulesSeen = true
				if len(f.Held) != 2 {
					t.Fatalf("rules.toml %+v; want the strictest base with the loosening held", f)
				}
			}
		}
		for _, s := range data.Settings {
			if s.Key == "mode" {
				modeSeen = true
				if s.Value != "silent-deny" {
					t.Fatalf("mode %v; want silent-deny, the strictest", s.Value)
				}
			}
		}
		if !rulesSeen || !modeSeen {
			t.Fatalf("config show has rules.toml %v and mode %v; want both", rulesSeen, modeSeen)
		}
	})
}

// A log whose tail was cut is found at start and not hidden: zoyyad serves
// on, `audit check` answers AUDIT_INVALID and `status` names it.
func TestZoyyadReportsATamperedLogFoundAtStart(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := storeOptions(dir)
	log, err := store.Open(context.Background(), store.Options{Dir: opts.Paths.State, Owner: opts.Owner})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := log.Audit(context.Background(), store.Entry{Who: store.WhoPerson, Command: "rule create", Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(opts.Paths.State, store.FileName)}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("DELETE FROM audit WHERE seq = 3")
	if cerr := db.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}

	serveOnce(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "audit check"})
		if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "AUDIT_INVALID" {
			t.Fatalf("audit check: %+v %v; want AUDIT_INVALID", resp, err)
		}
	})
	serveOnce(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "status"})
		if err != nil || !resp.OK {
			t.Fatalf("status: %+v %v", resp, err)
		}
		b, _ := json.Marshal(resp.Data)
		var data daemon.StatusData
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		if data.Log == nil || data.Log.State != "invalid" || data.Log.Problem == "" {
			t.Fatalf("status log %+v; want invalid with the problem", data.Log)
		}
	})
}

// serveOnce runs zoyyad until it answers on path, hands one connection to
// use, then stops it.
func serveOnce(t *testing.T, path string, opts config.Options, use func(context.Context, net.Conn)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, path, opts) }()
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dcancel()
	var c net.Conn
	for {
		var err error
		if c, err = transport.Dial(dctx, path, transport.DialConfig{ServerUID: uint32(os.Geteuid())}); err == nil {
			break
		}
		select {
		case <-dctx.Done():
			cancel()
			t.Fatalf("zoyyad did not answer: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	use(dctx, c)
	_ = c.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// storeOptions puts the config store in dir, owned by the test's account.
func storeOptions(dir string) config.Options {
	return config.Options{Owner: uint32(os.Getuid()),
		Paths: config.Paths{Dir: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state")}}
}

// umask reads the process's umask from a fresh file's mode.
func umask(t *testing.T) os.FileMode {
	t.Helper()
	d, err := os.MkdirTemp("", "zm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	p := filepath.Join(d, "probe")
	if err := os.Mkdir(p, 0o777); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return 0o777 &^ fi.Mode().Perm()
}
