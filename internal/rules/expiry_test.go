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

func TestParseExpiryEndTime(t *testing.T) {
	end := time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)
	valid := map[string]time.Time{
		"2026-12-14T10:05:00Z":      end,
		"2026-12-14T17:05:00+07:00": end,
		"2026-12-14T05:05:00-05:00": end,
	}
	for in, want := range valid {
		got, err := ParseExpiry(in)
		if err != nil {
			t.Errorf("ParseExpiry(%q): %v", in, err)
			continue
		}
		if got.Kind != ExpiresAt || !got.End.Equal(want) || got.End.Location() != time.UTC {
			t.Errorf("ParseExpiry(%q) = %+v, want an end time %v in UTC", in, got, want)
		}
	}
	for _, in := range []string{"2026-12-14", "2026-12-14T10:05:00", "2026-13-14T10:05:00Z", "2026-12-14T10:05:00.5Z", "2026-12-14 10:05:00Z", "10:05", "1d-2h"} {
		if _, err := ParseExpiry(in); err == nil {
			t.Errorf("ParseExpiry(%q) accepted", in)
		}
	}
}

func TestExpiryEndTimeStringRoundTrips(t *testing.T) {
	e := Expiry{Kind: ExpiresAt, End: time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)}
	if got := e.String(); got != "2026-12-14T10:05:00Z" {
		t.Fatalf("String = %q", got)
	}
	back, err := ParseExpiry(e.String())
	if err != nil || back != e {
		t.Fatalf("ParseExpiry(String) = %+v, %v", back, err)
	}
}

// A span has no start until someone says when it began. Resolve fixes the end
// at that moment, so the file can hold it and a lost state cannot stretch it.
func TestExpiryResolve(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 999, time.FixedZone("x", 7*3600))
	span, _ := ParseExpiry("5m")
	got := span.Resolve(now)
	want := Expiry{Kind: ExpiresAt, End: time.Date(2026, 12, 14, 3, 5, 0, 0, time.UTC)}
	if got != want {
		t.Fatalf("Resolve = %+v, want %+v", got, want)
	}
	for _, e := range []Expiry{{}, {Kind: ExpiresOnQuit}, {Kind: ExpiresOnLogout}, {Kind: ExpiresOnRestart}, want} {
		if got := e.Resolve(now); got != e {
			t.Errorf("Resolve changed %+v into %+v", e, got)
		}
	}
}
