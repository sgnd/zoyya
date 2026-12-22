package service

import (
	"bytes"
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
