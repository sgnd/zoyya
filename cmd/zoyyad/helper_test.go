package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sgnd/zoyya/internal/service"
)

// The package scripts' argument removes the queue's table and exits; a
// failure exits non-zero with the reason; any other arguments serve.
func TestHelperRemovesTheQueueTableAndExits(t *testing.T) {
	calls := 0
	ok := func() (bool, error) { calls++; return true, nil }
	var stderr bytes.Buffer
	if code, handled := helper([]string{service.RemoveTableArg}, ok, &stderr); !handled || code != 0 || calls != 1 {
		t.Fatalf("code %d handled %v calls %d", code, handled, calls)
	}
	fail := func() (bool, error) { return false, errors.New("no netlink") }
	if code, handled := helper([]string{service.RemoveTableArg}, fail, &stderr); !handled || code == 0 || !bytes.Contains(stderr.Bytes(), []byte("no netlink")) {
		t.Fatalf("code %d handled %v stderr %q", code, handled, stderr.String())
	}
	for _, args := range [][]string{nil, {"serve"}, {service.RemoveTableArg, "x"}} {
		if _, handled := helper(args, ok, &stderr); handled {
			t.Fatalf("args %q did not serve", args)
		}
	}
	if calls != 1 {
		t.Fatalf("the table was removed %d times", calls)
	}
}
