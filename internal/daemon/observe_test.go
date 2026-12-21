//go:build linux || darwin

package daemon

import (
	"database/sql"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

type connRow struct {
	path, account, direction, host, hostSource, ip, protocol, verdict, decidedBy, mode string
	port                                                                               int
}

// connRows reads the connection rows in the order they were written. The
// log must be closed first, so its queue is on disk.
func connRows(t *testing.T, dir string) []connRow {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT p.path, c.account, c.direction, c.host, c.host_source, c.ip, c.port,
		c.protocol, c.verdict, c.decided_by, c.mode FROM connections c JOIN programs p ON p.id = c.program_id ORDER BY c.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []connRow
	for rows.Next() {
		var r connRow
		if err := rows.Scan(&r.path, &r.account, &r.direction, &r.host, &r.hostSource, &r.ip, &r.port,
			&r.protocol, &r.verdict, &r.decidedBy, &r.mode); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Each connect the sensor reports becomes one row: allowed by the mode, since
// this step holds nothing, with the program proven or marked unknown.
func TestObserverWritesARowForEachConnect(t *testing.T) {
	st, dir := openLog(t)
	o := Observer{Log: st}
	o.Observe(sensor.Event{Seen: time.Now(), UID: 1000, Comm: "curl",
		Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
		IP:      netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6})
	o.Observe(sensor.Event{Seen: time.Now(), UID: 1001, Comm: "fake",
		Program: sensor.Program{Shown: "/usr/bin/git", Why: sensor.WhyNotOnHost},
		IP:      netip.MustParseAddr("::ffff:198.51.100.7"), Port: 53, Protocol: 17})
	o.Observe(sensor.Event{Seen: time.Now(), UID: 0, Comm: "gone",
		IP: netip.MustParseAddr("2001:db8::1"), Port: 80, Protocol: 132})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	want := []connRow{
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "allow", "mode", "silent-allow", 443},
		{"/usr/bin/git (not on the host)", "1001", "out", "", "unknown", "198.51.100.7", "udp", "allow", "mode", "silent-allow", 53},
		{"unknown (gone)", "0", "out", "", "unknown", "2001:db8::1", "132", "allow", "mode", "silent-allow", 80},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if s := st.Stats(); s.Written != 3 || s.Invalid != 0 {
		t.Fatalf("stats %+v", s)
	}
}

// With no log, an observed connect is dropped without a fault.
func TestObserverWithoutALogDropsTheRow(t *testing.T) {
	Observer{}.Observe(sensor.Event{Comm: "curl"})
}
