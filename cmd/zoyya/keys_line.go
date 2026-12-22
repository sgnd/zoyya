package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/sgnd/zoyya/internal/cli"
)

// maxLine bounds a line the picker reads: a longer one is not a number of
// the menu, and the rest of it is skipped.
const maxLine = 256

// lineKeys reads the picker's keys a line at a time, where keys cannot be
// read one by one (Windows, or a terminal that refused the settings): a
// number and Enter pick and run a line; Enter alone, q or the end of input
// leave.
type lineKeys struct {
	r       *bufio.Reader
	pending []cli.Key
	// reading carries the line a read in flight gets. The read cannot be
	// stopped: when ctx ends first it is left to finish, and its line is
	// never used, since the process leaves the picker then.
	reading chan lineRead
}

type lineRead struct {
	line string
	err  error
}

func newLineKeys(f *os.File) *lineKeys { return &lineKeys{r: bufio.NewReaderSize(f, maxLine)} }

func (k *lineKeys) InPlace() bool { return false }

func (k *lineKeys) Close() error { return nil }

func (k *lineKeys) Next(ctx context.Context) (cli.Key, error) {
	for len(k.pending) == 0 {
		if k.reading == nil {
			ch := make(chan lineRead, 1)
			k.reading = ch
			go func() {
				line, err := readLine(k.r)
				ch <- lineRead{line, err}
			}()
		}
		select {
		case <-ctx.Done():
			return cli.Key{}, ctx.Err()
		case got := <-k.reading:
			k.reading = nil
			switch {
			case errors.Is(got.err, io.EOF) && got.line == "":
				return cli.Key{Kind: cli.KeyLeave}, nil
			case got.err != nil && !errors.Is(got.err, io.EOF):
				return cli.Key{}, got.err
			}
			k.pending = lineToKeys(got.line)
		}
	}
	key := k.pending[0]
	k.pending = k.pending[1:]
	return key, nil
}

// lineToKeys is what one typed line means to the picker.
func lineToKeys(line string) []cli.Key {
	s := strings.TrimSpace(line)
	switch {
	case s == "", s == "q", s == "Q":
		return []cli.Key{{Kind: cli.KeyLeave}}
	case len(s) == 1 && s[0] >= '1' && s[0] <= '9':
		return []cli.Key{{Kind: cli.KeyDigit, Digit: int(s[0] - '0')}, {Kind: cli.KeyEnter}}
	}
	return []cli.Key{{Kind: cli.KeyOther}, {Kind: cli.KeyEnter}}
}

// readLine reads one line; past maxLine bytes the rest of the line is read
// and dropped.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	s := string(line)
	for errors.Is(err, bufio.ErrBufferFull) {
		// Too long to be a number of the menu: no choice, and not Enter
		// alone either.
		_, err = r.ReadSlice('\n')
		s = "-"
	}
	return s, err
}
