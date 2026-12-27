package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The data section names the set, its month from the lock, the licence
// and the credit word for word, and copies the licence text indented.
func TestDataSectionOfTheCountryDatabase(t *testing.T) {
	data, err := readData("testdata/data", dataSets)
	if err != nil {
		t.Fatal(err)
	}
	got := string(render(nil, "", data))
	want := "\nData sets: 1\n\n" + rule +
		"Data: DB-IP IP to Country Lite\n" +
		"Version: 2026-12\n" +
		"Licence: CC-BY-4.0\n" +
		"Credit: IP Geolocation by DB-IP (https://db-ip.com)\n" +
		"Source: https://db-ip.com/db/download/ip-to-country-lite\n" +
		"Installed as: /usr/share/zoyya/dbip-country-lite.mmdb, in the deb and rpm\n" +
		"\n--- LICENSE ---\n" +
		"    Attribution 4.0 International\n\n    The legal code.\n"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("got\n%s\nwant it to end with\n%s", got, want)
	}
	if strings.Contains(string(render(nil, "", nil)), "Data sets") {
		t.Error("notices with no data name a data section")
	}
}

func TestDataRefusesMissingFiles(t *testing.T) {
	root := t.TempDir()
	if _, err := readData(root, dataSets); err == nil || !strings.Contains(err.Error(), "packaging/country.lock cannot be read") {
		t.Fatalf("no lock: %v", err)
	}
	write := func(name, text string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("packaging/country.lock", "month=\n")
	if _, err := readData(root, dataSets); err == nil || !strings.Contains(err.Error(), "names no month") {
		t.Fatalf("no month: %v", err)
	}
	write("packaging/country.lock", "month=2026-12 rm -rf\n")
	if _, err := readData(root, dataSets); err == nil {
		t.Fatal("a month with spaces was taken")
	}
	write("packaging/country.lock", "month=2026-12\n")
	if _, err := readData(root, dataSets); err == nil || !strings.Contains(err.Error(), "licence text") {
		t.Fatalf("no licence: %v", err)
	}
}

// The repository itself has every file the data sets name.
func TestDataFilesOfTheRepository(t *testing.T) {
	data, err := readData("../..", dataSets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(data[0].text, "Attribution 4.0 International") {
		t.Errorf("the DB-IP licence text starts %q", data[0].text[:40])
	}
}
