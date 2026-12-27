package geo_test

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/geo"
	"github.com/sgnd/zoyya/internal/geo/geotest"
)

func TestCountry(t *testing.T) {
	db, err := geo.Open(geotest.File(t, map[string]string{
		"1.0.0.0/24":     "AU",
		"8.8.8.0/24":     "US",
		"103.10.0.0/16":  "ID",
		"2001:db8::/32":  "NL",
		"2400:cb00::/32": "ID",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"1.0.0.1":           "AU",
		"1.0.1.1":           geo.Unknown, // just past 1.0.0.0/24
		"8.8.8.8":           "US",
		"103.10.255.254":    "ID",
		"103.11.0.1":        geo.Unknown,
		"::ffff:8.8.8.8":    "US", // an IPv4 address in IPv6 form
		"2001:db8::1":       "NL",
		"2400:cb00:2048::1": "ID",
		"2400:cb01::1":      geo.Unknown,
		"192.168.1.1":       geo.Unknown,
		"::1":               geo.Unknown,
	} {
		if got := db.Country(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Country(%s) = %q, want %q", addr, got, want)
		}
	}
	if db.Type != "DBIP-Country-Lite" || !db.Built.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("Type %q, Built %v", db.Type, db.Built)
	}
}

func TestNilAndInvalid(t *testing.T) {
	var db *geo.DB
	if got := db.Country(netip.MustParseAddr("8.8.8.8")); got != geo.Unknown {
		t.Errorf("nil DB: %q", got)
	}
	ok, err := geo.Parse(geotest.Bytes(map[string]string{"8.8.8.0/24": "US"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := ok.Country(netip.Addr{}); got != geo.Unknown {
		t.Errorf("zero address: %q", got)
	}
}

func TestParseRefuses(t *testing.T) {
	good := geotest.Bytes(map[string]string{"8.8.8.0/24": "US"})
	for name, buf := range map[string][]byte{
		"empty":          nil,
		"no metadata":    []byte("hello"),
		"metadata only":  good[len(good)-120:],
		"tree too large": append([]byte{}, good[60:]...),
	} {
		if _, err := geo.Parse(buf); err == nil {
			t.Errorf("%s: Parse took it", name)
		}
	}
	if _, err := geo.Open("/nonexistent/country.mmdb"); !os.IsNotExist(err) {
		t.Errorf("Open of a missing file: %v", err)
	}
}

// TestRealFile reads the DB-IP file when ZOYYA_COUNTRY_DB names it. CI
// does not have it; a maintainer runs it after a new month is pinned.
func TestRealFile(t *testing.T) {
	path := os.Getenv("ZOYYA_COUNTRY_DB")
	if path == "" {
		t.Skip("ZOYYA_COUNTRY_DB is not set")
	}
	db, err := geo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"1.1.1.1": "AU", "192.168.0.1": geo.Unknown} {
		if got := db.Country(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Country(%s) = %q, want %q", addr, got, want)
		}
	}
	t.Logf("type %s, built %s", db.Type, db.Built)
}

// FuzzParse feeds damaged files to the reader: it may refuse them or
// answer Unknown, but never panic.
func FuzzParse(f *testing.F) {
	f.Add(geotest.Bytes(map[string]string{"8.8.8.0/24": "US", "2001:db8::/32": "NL"}), "8.8.8.8")
	f.Fuzz(func(t *testing.T, buf []byte, addr string) {
		db, err := geo.Parse(buf)
		if err != nil {
			return
		}
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return
		}
		_ = db.Country(a)
	})
}
