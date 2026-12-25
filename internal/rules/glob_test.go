package rules

import (
	"strings"
	"testing"
	"time"
)

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"*", "anything.at.all", false},
		{"*", "anything", true},
		{"a", "a", true},
		{"a", "b", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a?c", "abbc", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"*.example.com", ".example.com", true},
		{"cdn*.example.com", "cdn.example.com", true},
		{"cdn*.example.com", "cdn7.example.com", true},
		{"cdn*.example.com", "xcdn7.example.com", false},
		{"*a*b*c*", "xxaxxbxxcxx", true},
		{"*a*b*c*", "xxcxxbxxaxx", false},
		{"a*", "a", true},
		{"*a", "ba", true},
		{"*a", "ab", false},
		{"**", "x", true},
		{"a**b", "ab", true},
		{"a**b", "axxb", true},
		{"???", "abc", true},
		{"???", "ab", false},
		{"mail.*.com", "mail.x.com", true},
		{"mail.*.com", "mail.com", false},
		{"mail.*.com", "mail.x.y.com", false},
		{"example.*", "example.com", true},
		{"example.*", "example.attacker.net", false},
		{"a?c", "a.c", false},
		{"*a*", "b.a", false},
	}
	for _, tc := range cases {
		if got := globMatch(tc.pattern, tc.s); got != tc.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
}

// A pattern that is bad for a backtracking matcher must finish at once.
func TestGlobMatchIsNotExponential(t *testing.T) {
	pattern := strings.Repeat("*a", 8) + "*b"
	subject := strings.Repeat("a", 253)
	start := time.Now()
	if globMatch(pattern, subject) {
		t.Fatal("matched a subject without b")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("globMatch took %v", d)
	}
}

func TestRegexNamesDomain(t *testing.T) {
	for pattern, want := range map[string]bool{
		`localhost`:                 true,
		`(.+\.example\.com)`:        true,
		`^api[0-9]+\.example\.com$`: true,
		`.+\.com`:                   true,
		`.+`:                        false,
		`[a-z0-9.-]{2,}`:            false,
		`.+\..+`:                    false,
		`.+\.`:                      false,
		`.+\.-`:                     false,
		`foo\.com|.+`:               false,
		`.+com`:                     false,
	} {
		if got := regexNamesDomain(pattern); got != want {
			t.Errorf("regexNamesDomain(%q) = %v, want %v", pattern, got, want)
		}
	}
}
