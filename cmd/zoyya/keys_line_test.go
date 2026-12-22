package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/cli"
)

// Line mode: a number and Enter pick and run; Enter alone, q and the end of
// input leave; anything else, a number out of the menu's digits or a line
// too long to read whole, is no choice.
func TestLineKeysReadALineAtATime(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go func() {
		_, _ = w.WriteString("3\n  4 \nabc\n12\n" + strings.Repeat("9", 1000) + "\nq\n\n")
		w.Close()
	}()
	keys := newLineKeys(r)
	if keys.InPlace() {
		t.Fatal("line mode redraws nothing")
	}
	digit := func(n int) cli.Key { return cli.Key{Kind: cli.KeyDigit, Digit: n} }
	enter, other, leave := cli.Key{Kind: cli.KeyEnter}, cli.Key{Kind: cli.KeyOther}, cli.Key{Kind: cli.KeyLeave}
	want := []cli.Key{digit(3), enter, digit(4), enter, other, enter, other, enter, other, enter, leave, leave, leave}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i, wk := range want {
		got, err := keys.Next(ctx)
		if err != nil || got != wk {
			t.Fatalf("key %d = %+v, %v; want %+v", i, got, err, wk)
		}
	}
}

// A signal ends the wait for a line.
func TestLineKeysEndWithTheContext(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := newLineKeys(r).Next(ctx); err == nil {
		t.Error("the wait did not end with the context")
	}
}
