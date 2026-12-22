package service

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// notifySocket listens where a Notifier sends, as systemd does.
func notifySocket(t *testing.T) (string, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("", "n") // short: a socket path has a small limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return path, c
}

func receive(t *testing.T, c *net.UnixConn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 256)
	n, err := c.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(b[:n])
}

func TestNotifierSendsReadyStoppingAndPings(t *testing.T) {
	path, c := notifySocket(t)
	n := NotifierFromEnv(env(map[string]string{"NOTIFY_SOCKET": path, "WATCHDOG_USEC": "40000"}), 7)
	if n.Watchdog() != 20*time.Millisecond {
		t.Fatalf("watchdog every %v, want half of 40 ms", n.Watchdog())
	}
	if err := n.Ready(); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, c); got != "READY=1" {
		t.Fatalf("got %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.PingUntil(ctx) }()
	if got := receive(t, c); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
	cancel()
	<-done
	if err := n.Stopping(); err != nil {
		t.Fatal(err)
	}
	for { // pings sent before the stop may wait in the socket
		if got := receive(t, c); got == "STOPPING=1" {
			break
		} else if got != "WATCHDOG=1" {
			t.Fatalf("got %q", got)
		}
	}
}

func TestNotifierOutsideSystemdDoesNothing(t *testing.T) {
	for name, e := range map[string]map[string]string{
		"no socket":                    {"WATCHDOG_USEC": "1000000"},
		"a socket that is no path":     {"NOTIFY_SOCKET": "relative/s", "WATCHDOG_USEC": "1000000"},
		"the watchdog of another pid":  {"NOTIFY_SOCKET": "/nonexistent/s", "WATCHDOG_USEC": "1000000", "WATCHDOG_PID": "8"},
		"a watchdog of zero":           {"NOTIFY_SOCKET": "/nonexistent/s", "WATCHDOG_USEC": "0"},
		"a watchdog that is no number": {"NOTIFY_SOCKET": "/nonexistent/s", "WATCHDOG_USEC": "-5"},
	} {
		t.Run(name, func(t *testing.T) {
			n := NotifierFromEnv(env(e), 7)
			if n.Watchdog() != 0 {
				t.Fatalf("watchdog every %v", n.Watchdog())
			}
			done := make(chan struct{})
			go func() { defer close(done); n.PingUntil(context.Background()) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("PingUntil runs with no watchdog")
			}
		})
	}
	if err := NotifierFromEnv(env(nil), 7).Ready(); err != nil {
		t.Fatalf("Ready outside systemd: %v", err)
	}
}

func TestTheWatchdogOfThisPidCounts(t *testing.T) {
	n := NotifierFromEnv(env(map[string]string{"NOTIFY_SOCKET": "/run/s", "WATCHDOG_USEC": "10000000", "WATCHDOG_PID": "7"}), 7)
	if n.Watchdog() != 5*time.Second {
		t.Fatalf("watchdog every %v", n.Watchdog())
	}
}
