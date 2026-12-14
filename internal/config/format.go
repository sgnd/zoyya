package config

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
)

// Format is the newest file format this build reads. Format 1 has no format
// key; the first breaking change adds `format = 2` and a migration step.
const Format = 1

// ErrNewerFormat is the refusal of a file written for a newer zoyya.
var ErrNewerFormat = errors.New("newer file format")

// migration turns a file of one format into the next.
type migration func([]byte) ([]byte, error)

// migrations holds the step from each format to the next: migrations[n]
// turns format n into n+1. There is none while Format is 1.
var migrations = map[int]migration{}

// formatOf reads the top-level format key, before the first table, and
// returns the file's format. A file without the key is format 1. The scan is
// only for the message: a format key it misses is still refused, because no
// parser of format 1 knows the key.
func formatOf(data []byte) (int, error) {
	for line := range bytes.Lines(data) {
		s := bytes.TrimSpace(line)
		if len(s) == 0 || s[0] == '#' {
			continue
		}
		if s[0] == '[' {
			break
		}
		rest, ok := bytes.CutPrefix(s, []byte("format"))
		if !ok {
			continue
		}
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 || rest[0] != '=' {
			continue
		}
		value := bytes.TrimSpace(rest[1:])
		if i := bytes.IndexByte(value, '#'); i >= 0 {
			value = bytes.TrimSpace(value[:i])
		}
		n, err := strconv.Atoi(string(value))
		switch {
		case err != nil || n < 1:
			return 0, fmt.Errorf("format must be a whole number from 2 up, not %.40q", value)
		case n > Format:
			return 0, fmt.Errorf("%w: the file is format %d and this zoyya reads up to format %d: update zoyya", ErrNewerFormat, n, Format)
		case n == 1:
			return 0, errors.New("format 1 has no format key: remove the line")
		}
		return n, nil
	}
	return 1, nil
}

// migrate runs the steps from format from up to format to.
func migrate(data []byte, from, to int, steps map[int]migration) ([]byte, error) {
	for v := from; v < to; v++ {
		step, ok := steps[v]
		if !ok {
			return nil, fmt.Errorf("no migration from format %d", v)
		}
		next, err := step(data)
		if err != nil {
			return nil, fmt.Errorf("migrating format %d to %d: %w", v, v+1, err)
		}
		data = next
	}
	return data, nil
}
