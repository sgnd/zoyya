//go:build linux || darwin

package api

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

// The daemon refuses a connection over its limits with an answer and closes
// it without reading the request. The client's write then fails, but the
// answer is there to read, and Exchange returns it.
func TestExchangeReadsTheAnswerWhenTheServerClosedFirst(t *testing.T) {
	dir, err := os.MkdirTemp("", "za")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = WriteResponse(c, Response{Envelope: out.Envelope{Error: out.Errf(out.ServiceDenied, "", "too many open connections")}})
		_ = c.Close()
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-closed
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := Exchange(ctx, c, Request{API: Version, ID: NewID(), Command: "status"}, nil)
	if err != nil {
		t.Fatalf("Exchange: %v; want the server's answer", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != string(out.ServiceDenied) {
		t.Fatalf("answer %+v", resp)
	}
}

// serveLines answers one request on a new socket with the given lines.
func serveLines(t *testing.T, lines ...Response) net.Conn {
	t.Helper()
	dir, err := os.MkdirTemp("", "za")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := ReadRequest(c); err != nil {
			return
		}
		for _, l := range lines {
			_ = WriteResponse(c, l)
		}
	}()
	c, err := net.Dial("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// A prompt line goes to show, then the answer is read; a second prompt, or
// a prompt with nothing to show it, is an error, never a hang.
func TestExchangeShowsOnePromptThenReadsTheAnswer(t *testing.T) {
	req := Request{API: Version, ID: NewID(), Command: "service stop"}
	prompt := Response{ID: req.ID, Prompt: &Prompt{Text: "stop zoyyad", Code: "abc234"}}
	answer := Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: "service stop"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var shown []Prompt
	show := func(p Prompt) error { shown = append(shown, p); return nil }
	resp, err := Exchange(ctx, serveLines(t, prompt, answer), req, show)
	if err != nil || !resp.OK || len(shown) != 1 || shown[0].Code != "abc234" {
		t.Fatalf("resp %+v, err %v, shown %+v", resp, err, shown)
	}
	shown = nil
	if _, err := Exchange(ctx, serveLines(t, prompt, prompt, answer), req, show); err == nil || len(shown) != 1 {
		t.Fatalf("a second prompt: err %v, shown %d; want an error after one", err, len(shown))
	}
	if _, err := Exchange(ctx, serveLines(t, prompt, answer), req, nil); err == nil {
		t.Fatal("a prompt with nothing to show it was taken")
	}
}
