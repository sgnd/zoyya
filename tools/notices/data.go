package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// dataSet is data of others that the packages carry beside the programs:
// not linked, so go list does not see it, and named here by hand.
type dataSet struct {
	name    string
	licence string // an SPDX id
	credit  string // the credit the licence asks for, word for word
	source  string
	where   string // where the packages install it
	// lock is the file that pins the version, as key=value lines, and key
	// the line that names it; licenceFile is the licence text in the repo.
	lock, key, licenceFile string
}

// dataSets are the data the packages carry. A new one is added here, with
// its licence text in third_party/.
var dataSets = []dataSet{{
	name:        "DB-IP IP to Country Lite",
	licence:     "CC-BY-4.0",
	credit:      "IP Geolocation by DB-IP (https://db-ip.com)",
	source:      "https://db-ip.com/db/download/ip-to-country-lite",
	where:       "/usr/share/zoyya/dbip-country-lite.mmdb, in the deb and rpm",
	lock:        "packaging/country.lock",
	key:         "month",
	licenceFile: "third_party/db-ip/LICENSE",
}}

// dataEntry is a data set with its version and licence text read.
type dataEntry struct {
	dataSet
	version, text string
}

var lockValue = regexp.MustCompile(`^[0-9A-Za-z.-]{1,32}$`)

// readData reads the version and the licence text of each set under root.
// A file that is missing is an error: the packages would ship data whose
// notice is not written.
func readData(root string, sets []dataSet) ([]dataEntry, error) {
	var errs []error
	var out []dataEntry
	for _, d := range sets {
		e := dataEntry{dataSet: d}
		lock, err := readLimited(filepath.Join(root, d.lock))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s cannot be read", d.name, d.lock))
			continue
		}
		for _, l := range strings.Split(lock, "\n") {
			if v, ok := strings.CutPrefix(l, d.key+"="); ok {
				e.version = v
			}
		}
		if !lockValue.MatchString(e.version) {
			errs = append(errs, fmt.Errorf("%s: %s names no %s", d.name, d.lock, d.key))
			continue
		}
		text, err := readLimited(filepath.Join(root, d.licenceFile))
		if err != nil || strings.TrimSpace(text) == "" {
			errs = append(errs, fmt.Errorf("%s: the licence text %s cannot be read", d.name, d.licenceFile))
			continue
		}
		e.text = clean(text)
		out = append(out, e)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// renderData writes the data section of the notices file.
func renderData(data []dataEntry) string {
	if len(data) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\nData sets: %d\n", len(data))
	for _, d := range data {
		b.WriteString("\n" + rule)
		fmt.Fprintf(&b, "Data: %s\nVersion: %s\nLicence: %s\nCredit: %s\nSource: %s\nInstalled as: %s\n",
			d.name, d.version, d.licence, d.credit, d.source, d.where)
		fmt.Fprintf(&b, "\n--- %s ---\n%s\n", filepath.Base(d.licenceFile), indent(d.text))
	}
	return b.String()
}
