//go:build linux || darwin

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
)

func TestZoyyadAnswersStatus(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	ln, srv, _, err := listen(context.Background(), path, storeOptions(dir), nil)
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
	if ln, _, _, err := listen(context.Background(), filepath.Join(dir, "zoyyad.sock"), storeOptions(dir), nil); err == nil {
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
