package rules

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ExpiryKind says when a rule ends. The zero value is never.
type ExpiryKind uint8

// The kinds of expiry, as the --expires flag spells them.
const (
	ExpiresNever ExpiryKind = iota
	// ExpiresAfter is a span, the form a person types (--expires 5m). It has no
	// start, so a rule file refuses it: Resolve turns it into ExpiresAt.
	ExpiresAfter
	// ExpiresOnQuit ends it when the program that was running quits.
	ExpiresOnQuit
	// ExpiresOnLogout ends it when the person logs out.
	ExpiresOnLogout
	// ExpiresOnRestart ends it when the machine restarts.
	ExpiresOnRestart
	// ExpiresAt ends the rule at an absolute time. This is the form a rules
	// file holds for a temporary rule: nothing has to be remembered to end it.
	ExpiresAt
)

// Expiry is the life of a rule. The zero value is never. Span is used only by
// ExpiresAfter and End only by ExpiresAt. End is in UTC, in whole seconds.
type Expiry struct {
	Kind ExpiryKind
	Span time.Duration
	End  time.Time
}

// ExpiryContext is what the daemon knows about one rule. The engine keeps no
// state: the platform layer says what has happened since the rule was made.
type ExpiryContext struct {
	// Created is when the rule was made. A span without it has no start and
	// counts as ended.
	Created time.Time
	// ProgramQuit tells that the run of the program the rule was made for has ended.
	ProgramQuit bool
	// LoggedOut tells that the session the rule was made in has ended.
	LoggedOut bool
	// Restarted tells that the machine has restarted since the rule was made.
	Restarted bool
}

// Expired reports whether the rule has ended at now. A span with no known
// start counts as ended: a rule that cannot say when it ends must not live for
// ever. An unknown kind never ends.
func (e Expiry) Expired(now time.Time, ctx ExpiryContext) bool {
	switch e.Kind {
	case ExpiresAfter:
		if ctx.Created.IsZero() {
			return true
		}
		return !now.Before(ctx.Created.Add(e.Span))
	case ExpiresAt:
		return !now.Before(e.End)
	case ExpiresOnQuit:
		return ctx.ProgramQuit
	case ExpiresOnLogout:
		return ctx.LoggedOut
	case ExpiresOnRestart:
		return ctx.Restarted
	}
	return false
}

// Resolve gives a span its start: it returns the expiry that ends at now plus
// the span. Any other expiry comes back as it is. The command line resolves
// what the person typed before it writes the rule.
func (e Expiry) Resolve(now time.Time) Expiry {
	if e.Kind != ExpiresAfter {
		return e
	}
	return Expiry{Kind: ExpiresAt, End: now.UTC().Truncate(time.Second).Add(e.Span)}
}

const expiryWords = "never, quit, logout, restart"

func parseEndTime(s string) (Expiry, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return Expiry{}, fmt.Errorf("%q is not a span such as 5m, an end time such as 2026-12-14T10:05:00Z, or one of %s", s, expiryWords)
	}
	if t.Nanosecond() != 0 {
		return Expiry{}, fmt.Errorf("%q: an end time is in whole seconds", s)
	}
	return Expiry{Kind: ExpiresAt, End: t.UTC()}, nil
}

// ParseExpiry reads the value of --expires and of the expires key: a span (5m,
// 2h, 1d12h, units d, h, m and s), an end time (2026-12-14T10:05:00Z, whole
// seconds, any offset), or one of never, quit, logout and restart.
func ParseExpiry(s string) (Expiry, error) {
	switch s {
	case "":
		return Expiry{}, fmt.Errorf("empty: use a span such as 5m, or one of %s", expiryWords)
	case "never":
		return Expiry{}, nil
	case "quit":
		return Expiry{Kind: ExpiresOnQuit}, nil
	case "logout":
		return Expiry{Kind: ExpiresOnLogout}, nil
	case "restart":
		return Expiry{Kind: ExpiresOnRestart}, nil
	}
	if s[0] < '0' || s[0] > '9' {
		return Expiry{}, fmt.Errorf("%q is not a span such as 5m, 2h or 1d, or one of %s", s, expiryWords)
	}
	if strings.ContainsAny(s, "-:T") {
		return parseEndTime(s)
	}
	var total int64 // seconds
	seen := map[byte]bool{}
	for i := 0; i < len(s); {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i {
			return Expiry{}, fmt.Errorf("%q: expected a number before the unit", s)
		}
		if j-i > 9 {
			return Expiry{}, fmt.Errorf("%q: number too long", s)
		}
		if j == len(s) {
			return Expiry{}, fmt.Errorf("%q needs a unit: d, h, m or s", s)
		}
		n, _ := strconv.ParseInt(s[i:j], 10, 64)
		unit := s[j]
		var mult int64
		switch unit {
		case 'd':
			mult = 86400
		case 'h':
			mult = 3600
		case 'm':
			mult = 60
		case 's':
			mult = 1
		default:
			return Expiry{}, fmt.Errorf("%q: unknown unit %q, use d, h, m or s", s, string(unit))
		}
		if seen[unit] {
			return Expiry{}, fmt.Errorf("%q: the unit %c appears twice", s, unit)
		}
		seen[unit] = true
		total += n * mult
		i = j + 1
	}
	if total == 0 {
		return Expiry{}, fmt.Errorf("%q must be longer than zero", s)
	}
	if total > int64(MaxExpirySpan/time.Second) {
		return Expiry{}, fmt.Errorf("%q is longer than 366d, the longest span", s)
	}
	return Expiry{Kind: ExpiresAfter, Span: time.Duration(total) * time.Second}, nil
}

// String writes the expiry the way --expires reads it, in one canonical form.
func (e Expiry) String() string {
	switch e.Kind {
	case ExpiresAfter:
		secs := int64(e.Span / time.Second)
		var b strings.Builder
		for _, u := range []struct {
			c    byte
			secs int64
		}{{'d', 86400}, {'h', 3600}, {'m', 60}, {'s', 1}} {
			if n := secs / u.secs; n > 0 {
				b.WriteString(strconv.FormatInt(n, 10))
				b.WriteByte(u.c)
				secs -= n * u.secs
			}
		}
		return b.String()
	case ExpiresAt:
		return e.End.UTC().Format(time.RFC3339)
	case ExpiresOnQuit:
		return "quit"
	case ExpiresOnLogout:
		return "logout"
	case ExpiresOnRestart:
		return "restart"
	}
	return "never"
}

// validate reports what is wrong with the expiry, "" when nothing is. A span
// is not valid in a rule: it has no start.
func (e Expiry) validate() string {
	if e.Kind != ExpiresAt && !e.End.IsZero() {
		return "an end time is only for a rule that ends at a time"
	}
	switch e.Kind {
	case ExpiresNever, ExpiresOnQuit, ExpiresOnLogout, ExpiresOnRestart:
		if e.Span != 0 {
			return "a span is only for a rule that ends after a time"
		}
	case ExpiresAfter:
		return "a span has no start: give the rule an end time (Expiry.Resolve)"
	case ExpiresAt:
		switch {
		case e.Span != 0:
			return "a span is only for a rule that ends after a time"
		case e.End.IsZero():
			return "an end time is required"
		case e.End.Location() != time.UTC:
			return "the end time must be in UTC"
		case e.End.Nanosecond() != 0:
			return "the end time is in whole seconds"
		case e.End.Year() < 2000 || e.End.Year() > 9999:
			return "the end time must be in the years 2000 to 9999"
		}
	default:
		return "unknown kind of expiry"
	}
	return ""
}
