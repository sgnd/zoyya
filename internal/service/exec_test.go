package service

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestFirstLineIsSafeToPrint(t *testing.T) {
	for in, want := range map[string]string{
		"":                                "",
		"\n\n  Failed to start: no\nmore": "Failed to start: no",
		"a\x1b[31mb":                      "a?[31mb",
	} {
		if got := firstLine(in); got != want {
			t.Errorf("firstLine(%q) = %q, want %q", in, got, want)
		}
	}
	long := firstLine(string(bytes.Repeat([]byte("x"), 500)))
	if len(long) != 203 {
		t.Errorf("a long line is %d bytes", len(long))
	}
}

func TestLimitedKeepsAtMostN(t *testing.T) {
	var b bytes.Buffer
	l := &limited{w: &b, n: 4}
	for _, s := range []string{"ab", "cdef", "gh"} {
		if n, err := l.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", s, n, err)
		}
	}
	if b.String() != "abcd" {
		t.Fatalf("kept %q", b.String())
	}
}

// A line longer than 1 MiB ends the read with an error, not a cut line.
func TestLinesRefusesALineOverTheBound(t *testing.T) {
	var got int
	err := Exec{}.Lines(context.Background(), func([]byte) error { got++; return nil }, "head", "-c", "2000000", "/dev/zero")
	if err == nil || !strings.Contains(err.Error(), "too long") || got != 0 {
		t.Fatalf("%d lines, %v", got, err)
	}
	// A line under the bound reads.
	err = Exec{}.Lines(context.Background(), func([]byte) error { got++; return nil }, "head", "-c", "1000000", "/dev/zero")
	if err != nil || got != 1 {
		t.Fatalf("%d lines, %v", got, err)
	}
}
