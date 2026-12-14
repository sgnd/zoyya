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
	// ExpiresAfter ends the rule a span after it was created.
	ExpiresAfter
	// ExpiresOnQuit ends it when the program that was running quits.
	ExpiresOnQuit
	// ExpiresOnLogout ends it when the person logs out.
	ExpiresOnLogout
	// ExpiresOnRestart ends it when the machine restarts.
	ExpiresOnRestart
)

// Expiry is the life of a rule. The zero value is never. Span is used only by
// ExpiresAfter.
type Expiry struct {
	Kind ExpiryKind
	Span time.Duration
}

// ExpiryContext is what the daemon knows about one rule. The engine keeps no
// state: the platform layer says what has happened since the rule was made.
type ExpiryContext struct {
	// Created is when the rule was made. Without it a span never ends.
	Created time.Time
	// ProgramQuit tells that the run of the program the rule was made for has ended.
	ProgramQuit bool
	// LoggedOut tells that the session the rule was made in has ended.
	LoggedOut bool
	// Restarted tells that the machine has restarted since the rule was made.
	Restarted bool
}

// Expired reports whether the rule has ended at now. An unknown kind never ends.
func (e Expiry) Expired(now time.Time, ctx ExpiryContext) bool {
	switch e.Kind {
	case ExpiresAfter:
		if ctx.Created.IsZero() {
			return false
		}
		return !now.Before(ctx.Created.Add(e.Span))
	case ExpiresOnQuit:
		return ctx.ProgramQuit
	case ExpiresOnLogout:
		return ctx.LoggedOut
	case ExpiresOnRestart:
		return ctx.Restarted
	}
	return false
}

const expiryWords = "never, quit, logout, restart"

// ParseExpiry reads the value of --expires: a span (5m, 2h, 1d12h, units d, h,
// m and s), or one of never, quit, logout and restart.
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
	case ExpiresOnQuit:
		return "quit"
	case ExpiresOnLogout:
		return "logout"
	case ExpiresOnRestart:
		return "restart"
	}
	return "never"
}

// validate reports what is wrong with the expiry, "" when nothing is.
func (e Expiry) validate() string {
	switch e.Kind {
	case ExpiresNever, ExpiresOnQuit, ExpiresOnLogout, ExpiresOnRestart:
		if e.Span != 0 {
			return "a span is only for a rule that ends after a time"
		}
	case ExpiresAfter:
		switch {
		case e.Span <= 0:
			return "a span must be longer than zero"
		case e.Span > MaxExpirySpan:
			return "a span must not be longer than 366d"
		case e.Span%time.Second != 0:
			return "a span is whole seconds"
		}
	default:
		return "unknown kind of expiry"
	}
	return ""
}
