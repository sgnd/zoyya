package service

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestParseLine(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		ok   bool
		want Line
	}{
		"text": {`{"__REALTIME_TIMESTAMP":"1766484000123456","PRIORITY":"3","MESSAGE":"zoyyad: the log is not open"}`, true,
			Line{At: "2025-12-23T10:00:00.123456Z", Priority: 3, Message: "zoyyad: the log is not open"}},
		"bytes that are not UTF-8": {`{"__REALTIME_TIMESTAMP":"1766484000000000","MESSAGE":[104,105,255]}`, true,
			Line{At: "2025-12-23T10:00:00.000000Z", Priority: 6, Message: "hi\uFFFD"}},
		"a priority out of range": {`{"__REALTIME_TIMESTAMP":"1766484000000000","PRIORITY":"9","MESSAGE":"x"}`, true,
			Line{At: "2025-12-23T10:00:00.000000Z", Priority: 6, Message: "x"}},
		"no time":      {`{"MESSAGE":"x"}`, false, Line{}},
		"not JSON":     {`-- No entries --`, false, Line{}},
		"no message":   {`{"__REALTIME_TIMESTAMP":"1766484000000000"}`, true, Line{At: "2025-12-23T10:00:00.000000Z", Priority: 6}},
		"control text": {`{"__REALTIME_TIMESTAMP":"1766484000000000","MESSAGE":"a\u001b[31mb\nc"}`, true, Line{At: "2025-12-23T10:00:00.000000Z", Priority: 6, Message: "a\x1b[31mb\nc"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := parseLine([]byte(c.in))
			if ok != c.ok || got != c.want {
				t.Fatalf("got %+v, %v; want %+v, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

// A message longer than the bound is cut on a whole character.
func TestParseLineCutsALongMessageOnACharacter(t *testing.T) {
	msg := strings.Repeat("é", maxMessage) // two bytes each
	l, ok := parseLine([]byte(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":"` + msg + `"}`))
	if !ok || !utf8.ValidString(l.Message) || len(l.Message) > maxMessage+3 || !strings.HasSuffix(l.Message, "...") {
		t.Fatalf("message of %d bytes, valid %v", len(l.Message), utf8.ValidString(l.Message))
	}
}

func TestJournalArgs(t *testing.T) {
	since := time.Unix(1766484000, 0)
	got := journalArgs(ReadOptions{Since: since})
	if !slices.Contains(got, "@1766484000") || !slices.Contains(got, UnitName) || !slices.Contains(got, "json") ||
		got[len(got)-1] != "10000" || slices.Contains(got, "--follow") {
		t.Fatalf("args %q", got)
	}
	got = journalArgs(ReadOptions{Follow: true})
	if !slices.Contains(got, "--follow") || slices.Contains(got, "--since") {
		t.Fatalf("follow args %q", got)
	}
}

func TestReadSkipsWhatIsNotALine(t *testing.T) {
	sys := &fakeSystem{lines: [][]byte{
		[]byte(`{"__REALTIME_TIMESTAMP":"1766484000000000","MESSAGE":"one"}`),
		[]byte(`garbage`),
		[]byte(`{"__REALTIME_TIMESTAMP":"1766484001000000","MESSAGE":"two"}`),
	}}
	var got []string
	err := Manager{Sys: sys}.Read(context.Background(), ReadOptions{}, func(l Line) error {
		got = append(got, l.Message)
		return nil
	})
	if err != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("%q, %v", got, err)
	}
	if !strings.HasPrefix(sys.ran[0], "journalctl --unit "+UnitName) {
		t.Fatalf("ran %q", sys.ran)
	}
}
