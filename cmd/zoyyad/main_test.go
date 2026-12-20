//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
	"github.com/sgnd/zoyya/internal/out"
)

func TestZoyyadAnswersStatus(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	ln, srv, _, err := listen(context.Background(), path, storeOptions(dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o755 {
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
	// No process-tree check is wired, so the caller is unknown.
	if caller, _ := data["caller"].(map[string]any); caller["kind"] != "unknown" {
		t.Fatalf("caller %v; want unknown", data["caller"])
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
	if ln, _, _, err := listen(context.Background(), filepath.Join(dir, "zoyyad.sock"), storeOptions(dir)); err == nil {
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
}

// hupDuringStart sends SIGHUP to this process on its first call, which
// config.New makes while zoyyad starts, before the socket is bound. Its
// second call is a reload or a poll of the running daemon.
type hupDuringStart struct {
	mu    sync.Mutex
	calls int
	again chan struct{}
}

func (h *hupDuringStart) Managed(context.Context) (config.Managed, error) {
	h.mu.Lock()
	h.calls++
	n := h.calls
	h.mu.Unlock()
	switch n {
	case 1:
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			return config.Managed{}, err
		}
		// Without a handler the signal ends the process by now.
		time.Sleep(200 * time.Millisecond)
	case 2:
		close(h.again)
	}
	return config.Managed{}, nil
}

// A SIGHUP that arrives while zoyyad starts is a reload like any other; the
// default action of the signal would end zoyyad.
func TestASIGHUPDuringTheStartDoesNotEndZoyyad(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	src := &hupDuringStart{again: make(chan struct{})}
	opts := storeOptions(dir)
	opts.Managed = src

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, filepath.Join(dir, "run", "zoyyad.sock"), opts) }()
	select {
	case <-src.again:
	case err := <-done:
		t.Fatalf("run returned during the start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("zoyyad did not ask the managed source again after the start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after its context ended")
	}
}

// storeOptions puts the config store in dir, owned by the test's account.
func storeOptions(dir string) config.Options {
	return config.Options{Owner: uint32(os.Getuid()),
		Paths: config.Paths{Dir: filepath.Join(dir, "etc"), State: filepath.Join(dir, "state")}}
}

// zoyyad exits with the exit code the catalog gives an error's code, as
// zoyya does: PLATFORM_UNSUPPORTED is 2, an error without a code is 1.
func TestZoyyadExitsWithTheCodesExit(t *testing.T) {
	_, _, _, err := listen(context.Background(), "", config.Options{})
	if got := exitCode(err); got != 2 {
		t.Errorf("PLATFORM_UNSUPPORTED: exit %d; want 2 (err %v)", got, err)
	}
	if got := exitCode(errors.New("listening failed")); got != 1 {
		t.Errorf("an error without a code: exit %d; want 1", got)
	}
	// A typed error built without Errf has no exit code set; an error never
	// exits 0.
	if got := exitCode(&out.Error{Code: string(out.PlatformUnsupported)}); got != 1 {
		t.Errorf("a typed error without an exit code: exit %d; want 1", got)
	}
}

// A service manager may start zoyyad with a strict umask. The socket folder
// zoyyad makes must still be 0755, or no account but root reaches the socket.
func TestTheSocketFolderIs0755UnderAStrictUmask(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "zoyyad.sock")

	old := syscall.Umask(0o077)
	ln, _, _, err := listen(context.Background(), path, storeOptions(dir))
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("socket folder mode = %v; want a folder with 0755", fi.Mode())
	}
}
