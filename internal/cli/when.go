package cli

import (
	"regexp"
	"strconv"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

// spanAgo is a span back from now: a number and s, m, h or d.
var spanAgo = regexp.MustCompile(`^([0-9]{1,6})(s|m|h|d)$`)

var spanUnit = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}

// maxAgo bounds a span back from now: about a hundred years.
const maxAgo = 36500 * 24 * time.Hour

// parseWhen reads a value of a flag of type when (--since, --until): a span
// back from now (30m, 7d), today, yesterday, a date (2026-12-01, the start
// of that day in local time) or a time in RFC 3339. now is the time to count
// from.
func parseWhen(flag, s string, now time.Time) (time.Time, *out.Error) {
	if m := spanAgo.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1]) // at most six digits: it fits
		d := time.Duration(n) * spanUnit[m[2]]
		if d > maxAgo {
			return time.Time{}, whenErr(flag)
		}
		return now.Add(-d), nil
	}
	midnight := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()) }
	switch s {
	case "today":
		return midnight(now), nil
	case "yesterday":
		return midnight(now).AddDate(0, 0, -1), nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, now.Location()); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, whenErr(flag)
}

func whenErr(flag string) *out.Error {
	return out.Usage("--%s takes a span back from now (30m, 7d), today, yesterday, a date (2026-12-01) or a time (2026-12-01T09:00:00Z)", flag)
}
