package rules

import (
	"testing"
	"time"
)

func TestParseExpiry(t *testing.T) {
	day := 24 * time.Hour
	valid := []struct {
		in   string
		want Expiry
	}{
		{"never", Expiry{}},
		{"quit", Expiry{Kind: ExpiresOnQuit}},
		{"logout", Expiry{Kind: ExpiresOnLogout}},
		{"restart", Expiry{Kind: ExpiresOnRestart}},
		{"5m", Expiry{Kind: ExpiresAfter, Span: 5 * time.Minute}},
		{"30s", Expiry{Kind: ExpiresAfter, Span: 30 * time.Second}},
		{"2h", Expiry{Kind: ExpiresAfter, Span: 2 * time.Hour}},
		{"1h30m", Expiry{Kind: ExpiresAfter, Span: 90 * time.Minute}},
		{"30m1h", Expiry{Kind: ExpiresAfter, Span: 90 * time.Minute}},
		{"2d", Expiry{Kind: ExpiresAfter, Span: 2 * day}},
		{"1d12h", Expiry{Kind: ExpiresAfter, Span: 36 * time.Hour}},
		{"366d", Expiry{Kind: ExpiresAfter, Span: 366 * day}},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.in, func(t *testing.T) {
			got, err := ParseExpiry(tc.in)
			if err != nil {
				t.Fatalf("ParseExpiry(%q) error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParseExpiry(%q) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}

	invalid := []struct{ in, want string }{
		{"", "empty"},
		{"5", "unit"},
		{"0", "unit"},
		{"0m", "longer than zero"},
		{"-5m", "never, quit, logout, restart"},
		{"5x", "unit"},
		{"m", "never, quit, logout, restart"},
		{"1d1d", "twice"},
		{"5 m", "unit"},
		{"1.5h", "unit"},
		{"367d", "longer than 366d"},
		{"999999999d", "longer than 366d"},
		{"10000000000m", "number"},
		{"Never", "never, quit, logout, restart"},
		{"forever", "never, quit, logout, restart"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.in, func(t *testing.T) {
			_, err := ParseExpiry(tc.in)
			if err == nil {
				t.Fatalf("ParseExpiry(%q) accepted", tc.in)
			}
			if !contains(err.Error(), tc.want) {
				t.Fatalf("ParseExpiry(%q) error %q, want it to mention %q", tc.in, err, tc.want)
			}
		})
	}
}

func TestExpiryStringIsCanonical(t *testing.T) {
	cases := map[string]string{
		"never":   "never",
		"quit":    "quit",
		"5m":      "5m",
		"90m":     "1h30m",
		"30m1h":   "1h30m",
		"36h":     "1d12h",
		"1d12h5s": "1d12h5s",
		"2d":      "2d",
		"60s":     "1m",
	}
	for in, want := range cases {
		e, err := ParseExpiry(in)
		if err != nil {
			t.Fatalf("ParseExpiry(%q): %v", in, err)
		}
		if got := e.String(); got != want {
			t.Errorf("Expiry(%q).String() = %q, want %q", in, got, want)
		}
		again, err := ParseExpiry(e.String())
		if err != nil || again != e {
			t.Errorf("Expiry(%q) does not survive String and Parse: %+v, %v", in, again, err)
		}
	}
}

func TestExpired(t *testing.T) {
	created := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	span := Expiry{Kind: ExpiresAfter, Span: 5 * time.Minute}
	cases := []struct {
		name string
		e    Expiry
		now  time.Time
		ctx  ExpiryContext
		want bool
	}{
		{"never stays", Expiry{}, created.Add(1000 * time.Hour), ExpiryContext{Created: created, ProgramQuit: true, LoggedOut: true, Restarted: true}, false},
		{"span before the end", span, created.Add(5*time.Minute - time.Nanosecond), ExpiryContext{Created: created}, false},
		{"span at the end", span, created.Add(5 * time.Minute), ExpiryContext{Created: created}, true},
		{"span after the end", span, created.Add(time.Hour), ExpiryContext{Created: created}, true},
		{"span with a clock that went back", span, created.Add(-time.Hour), ExpiryContext{Created: created}, false},
		{"span without a creation time stays", span, created.Add(time.Hour), ExpiryContext{}, false},
		{"span ignores the events", span, created, ExpiryContext{Created: created, ProgramQuit: true, LoggedOut: true, Restarted: true}, false},
		{"quit not yet", Expiry{Kind: ExpiresOnQuit}, created, ExpiryContext{LoggedOut: true, Restarted: true}, false},
		{"quit", Expiry{Kind: ExpiresOnQuit}, created, ExpiryContext{ProgramQuit: true}, true},
		{"logout not yet", Expiry{Kind: ExpiresOnLogout}, created, ExpiryContext{ProgramQuit: true, Restarted: true}, false},
		{"logout", Expiry{Kind: ExpiresOnLogout}, created, ExpiryContext{LoggedOut: true}, true},
		{"restart not yet", Expiry{Kind: ExpiresOnRestart}, created, ExpiryContext{ProgramQuit: true, LoggedOut: true}, false},
		{"restart", Expiry{Kind: ExpiresOnRestart}, created, ExpiryContext{Restarted: true}, true},
		{"unknown kind stays", Expiry{Kind: ExpiryKind(99)}, created, ExpiryContext{ProgramQuit: true, LoggedOut: true, Restarted: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.e.Expired(tc.now, tc.ctx); got != tc.want {
				t.Fatalf("Expired = %v, want %v", got, tc.want)
			}
		})
	}
}
