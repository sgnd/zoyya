package main

import (
	"bytes"
	"testing"
)

func TestRunSaysNotBuilt(t *testing.T) {
	var buf bytes.Buffer
	if code := run(&buf); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if got := buf.String(); got != notBuilt {
		t.Fatalf("stderr = %q, want %q", got, notBuilt)
	}
}
