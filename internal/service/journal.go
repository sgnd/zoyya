package service

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxLines bounds how many lines one `service read` without --follow shows:
// the newest ones.
const MaxLines = 10000

// maxMessage bounds the bytes of one message shown; a longer one is cut.
const maxMessage = 8192

// Line is one line of zoyyad's log.
type Line struct {
	At       string `json:"at"`       // UTC, RFC 3339 with microseconds
	Priority int    `json:"priority"` // syslog's: 0 emergency to 7 debug
	Message  string `json:"message"`
}

// ReadOptions choose the lines of `service read`. A zero time is no bound.
type ReadOptions struct {
	Since, Until time.Time
	Follow       bool
}

// journalArgs are journalctl's arguments for o: zoyyad's unit only, one JSON
// object per line, times as seconds since the epoch so no time zone is read
// twice.
func journalArgs(o ReadOptions) []string {
	args := []string{"--unit", UnitName, "--no-pager", "--output", "json", "--quiet"}
	if !o.Since.IsZero() {
		args = append(args, "--since", "@"+strconv.FormatInt(o.Since.Unix(), 10))
	}
	if !o.Until.IsZero() {
		args = append(args, "--until", "@"+strconv.FormatInt(o.Until.Unix(), 10))
	}
	if o.Follow {
		return append(args, "--follow", "--lines", "10")
	}
	return append(args, "--lines", strconv.Itoa(MaxLines))
}

// Read gives each line of zoyyad's log to each, oldest first. With Follow it
// goes on with new lines until ctx ends. A line journalctl writes that is not
// one of its JSON objects is skipped.
func (m Manager) Read(ctx context.Context, o ReadOptions, each func(Line) error) error {
	return m.Sys.Lines(ctx, func(b []byte) error {
		l, ok := parseLine(b)
		if !ok {
			return nil
		}
		return each(l)
	}, "journalctl", journalArgs(o)...)
}

// parseLine reads one of journalctl's JSON objects. MESSAGE is a string, or
// an array of bytes when it is not valid UTF-8; such bytes are read as UTF-8
// with each bad byte replaced. The text is not made safe for a terminal
// here: whoever prints it does that.
func parseLine(b []byte) (Line, bool) {
	var raw struct {
		At       string          `json:"__REALTIME_TIMESTAMP"`
		Priority string          `json:"PRIORITY"`
		Message  json.RawMessage `json:"MESSAGE"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return Line{}, false
	}
	us, err := strconv.ParseInt(raw.At, 10, 64)
	if err != nil {
		return Line{}, false
	}
	l := Line{At: time.UnixMicro(us).UTC().Format("2006-01-02T15:04:05.000000Z07:00"), Priority: 6}
	if p, err := strconv.Atoi(raw.Priority); err == nil && p >= 0 && p <= 7 {
		l.Priority = p
	}
	var text string
	if json.Unmarshal(raw.Message, &text) != nil {
		var bs []byte
		var ints []int
		if json.Unmarshal(raw.Message, &ints) == nil {
			for _, i := range ints {
				bs = append(bs, byte(i))
			}
		}
		text = string(bs)
	}
	text = strings.ToValidUTF8(text, "\uFFFD")
	if len(text) > maxMessage {
		cut := maxMessage
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "..."
	}
	l.Message = text
	return l, true
}
