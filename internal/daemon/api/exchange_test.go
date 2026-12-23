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
