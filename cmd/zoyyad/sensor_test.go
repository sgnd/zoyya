//go:build linux || darwin

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// zoyyad runs the sensor it is given: each connect the sensor sees lands in
// the log, and doctor lists what the sensor found.
func TestZoyyadWritesARowForEachConnectTheSensorSees(t *testing.T) {
	dir, err := os.MkdirTemp("", "zd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := storeOptions(dir)
	fake := &sensor.Fake{
		Events: []sensor.Event{{Seen: time.Now(), UID: 1000, Comm: "curl",
			Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
			IP:      netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6}},
		Found: []sensor.Check{{Name: "programs", Status: sensor.OK, Message: "attached"}},
	}
	serveOnceWith(t, filepath.Join(dir, "run", "zoyyad.sock"), opts, fake, func(ctx context.Context, c net.Conn) {
		resp, err := api.Exchange(ctx, c, api.Request{API: api.Version, ID: api.NewID(), Command: "doctor"}, nil)
		if err != nil || !resp.OK {
			t.Fatalf("doctor: %+v %v", resp, err)
		}
		b, _ := json.Marshal(resp.Data)
		var d api.DoctorData
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range d.Checks {
			found = found || (c.Name == "sensor: programs" && c.Status == api.CheckOK)
		}
		if !found {
			t.Errorf("doctor does not list the sensor's finding: %+v", d.Checks)
		}
	})
	u := url.URL{Scheme: "file", Path: filepath.Join(opts.Paths.State, store.FileName), RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var path, ip string
	var n int
	if err := db.QueryRow(`SELECT count(*), max(p.path), max(c.ip) FROM connections c
		JOIN programs p ON p.id = c.program_id`).Scan(&n, &path, &ip); err != nil {
		t.Fatal(err)
	}
	if n != 1 || path != "/usr/bin/curl" || ip != "192.0.2.1" {
		t.Fatalf("%d rows, %q %q; want the one connect the sensor saw", n, path, ip)
	}
}
