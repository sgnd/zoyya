package ci

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// checkPin runs packaging/country.sh check on date with a lock that pins
// month, and returns its exit code and what it said.
func checkPin(t *testing.T, month, date string) (int, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "packaging", "country.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "packaging")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	lock := "month=" + month + "\ngz_sha256=" + sum + "\nmmdb_sha256=" + sum + "\n"
	for name, text := range map[string]string{"country.sh": string(script), "country.lock": lock} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("bash", filepath.Join(dir, "country.sh"), "check", date).CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if exit != nil {
		return exit.ExitCode(), string(out)
	}
	return 0, string(out)
}

// The server keeps a month until the first day of the second month after
// it. The check passes 8 days before that day and fails from 7 days before
// it, over the end of a year and in a leap February too.
func TestTheCountryPinWarnsSevenDaysAhead(t *testing.T) {
	for _, c := range []struct {
		month, date string
		code        int
		says        string
	}{
		{"2026-12", "2026-12-31", 0, "in 32 days, on 2027-02-01"},
		{"2026-12", "2027-01-24", 0, "in 8 days, on 2027-02-01"},
		{"2026-12", "2027-01-25", 1, "in 7 days, on 2027-02-01"},
		{"2026-12", "2027-01-31", 1, "in 1 days, on 2027-02-01"},
		{"2026-12", "2027-02-01", 1, "left the server on 2027-02-01"},
		{"2026-12", "2027-08-09", 1, "left the server on 2027-02-01"},
		{"2026-11", "2026-12-24", 0, "in 8 days, on 2027-01-01"},
		{"2026-11", "2026-12-25", 1, "in 7 days, on 2027-01-01"},
		{"2028-01", "2028-02-22", 0, "in 8 days, on 2028-03-01"},
		{"2028-01", "2028-02-23", 1, "in 7 days, on 2028-03-01"},
		{"2026-12", "tomorrow", 2, "is not a date"},
	} {
		code, said := checkPin(t, c.month, c.date)
		if code != c.code || !strings.Contains(said, c.says) {
			t.Errorf("%s on %s: exit %d, %q; want exit %d and %q", c.month, c.date, code, said, c.code, c.says)
		}
	}
}
