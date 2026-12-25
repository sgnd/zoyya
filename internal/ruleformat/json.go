package ruleformat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
)

// decodeJSON decodes exactly one JSON value from data into v.
func decodeJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the file is not JSON of this format: %w", ErrFormat)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("the file holds more after its JSON value: %w", ErrFormat)
	}
	return nil
}

// textOf reads a JSON string, or a number as its text.
func textOf(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String(), true
	}
	return "", false
}

// listOf reads a JSON string or an array of strings. An empty list or an
// empty text is refused: a destination left empty would match any.
func listOf(raw json.RawMessage) ([]string, bool) {
	var l []string
	var s string
	if json.Unmarshal(raw, &s) == nil {
		l = []string{s}
	} else if json.Unmarshal(raw, &l) != nil {
		return nil, false
	}
	if len(l) == 0 || slices.Contains(l, "") {
		return nil, false
	}
	return l, true
}

// isUnset reports whether raw is absent in effect: null, false, 0 or "".
func isUnset(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "null", "false", "0", `""`:
		return true
	}
	return false
}

// shown is a value from the file as a message may name it: short and
// quoted, so no text of the file reads as zoyya's own.
func shown(raw json.RawMessage) string {
	if s, ok := textOf(raw); ok {
		if _, err := strconv.ParseFloat(s, 64); err == nil && len(s) <= 20 {
			return s
		}
		return fmt.Sprintf("%.64q", s)
	}
	return "of the wrong type"
}

// isAddress reports whether s is an IP address or a prefix.
func isAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}
