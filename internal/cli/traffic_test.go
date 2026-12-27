package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

func trafficArgsOf(t *testing.T, req api.Request) api.TrafficListArgs {
	t.Helper()
	var a api.TrafficListArgs
	dec := json.NewDecoder(bytes.NewReader(req.Args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("args %s: %v", req.Args, err)
	}
	return a
}

// trafficPages answers connection traffic list with the pages given, in
// turn, and keeps the requests.
func trafficPages(ps ...api.TrafficListData) *daemonStub {
	i := 0
	return &daemonStub{answer: func(req api.Request) (api.Response, error) {
		if i >= len(ps) {
			return api.Response{}, errors.New("no more pages in the stub")
		}
		p := ps[i]
		i++
		if p.Rows == nil {
			p.Rows = []api.TrafficRow{}
		}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: p}}, nil
	}}
}

func TestConnectionTrafficSendsTheFlagsAsArguments(t *testing.T) {
	for _, now := range clocks {
		d := trafficPages(api.TrafficListData{Accounts: "all", Unit: "hour"})
		until, sent := tomorrowAt10(now)
		r := runAt(t, d, now, "connection", "traffic", "list", "--group", "program", "--since", "2h", "--until", until, "-n", "5")
		if r.code != 0 {
			t.Fatalf("at %v: exit %d %s %s", now, r.code, r.stdout, r.stderr)
		}
		want := api.TrafficListArgs{Since: now.Add(-2 * time.Hour).UTC().Format(time.RFC3339), Until: sent, Group: "program", Limit: 5}
		if a := trafficArgsOf(t, d.reqs[0]); a != want {
			t.Fatalf("at %v: args %+v\nwant %+v", now, a, want)
		}
		if d.reqs[0].Command != "connection traffic list" || d.reqs[0].DryRun {
			t.Fatalf("request %+v", d.reqs[0])
		}
	}
	// Without --since: the last day.
	now := clocks[0]
	d := trafficPages(api.TrafficListData{Accounts: "all", Unit: "hour"})
	if r := runAt(t, d, now, "connection", "traffic", "list"); r.code != 0 {
		t.Fatalf("exit %d %s", r.code, r.stderr)
	}
	if a := trafficArgsOf(t, d.reqs[0]); a.Since != now.Add(-24*time.Hour).UTC().Format(time.RFC3339) || a.Until != "" || a.Limit != defaultListLimit {
		t.Fatalf("args %+v", a)
	}
}

func TestConnectionTrafficText(t *testing.T) {
	r := runWith(t, trafficPages(api.TrafficListData{Accounts: "own", Unit: "minute", Group: "program",
		Rows: []api.TrafficRow{{Program: "/usr/bin/curl", UpBytes: 1536, DownBytes: 3 << 20}, {Program: "/usr/bin/dig", UpBytes: 80, DownBytes: 200}}}),
		true, caller.Person, "connection", "traffic", "list", "--group", "program")
	for _, want := range []string{
		"      SENT    RECEIVED  PROGRAM\n",
		"   1.5 KiB     3.0 MiB  /usr/bin/curl\n",
		"      80 B       200 B  /usr/bin/dig\n",
		"Bytes per minute, counted from the IP header on.\n",
		"Only your account's traffic is shown; with sudo, every account's.\n",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %q in\n%s", want, r.stdout)
		}
	}
	r = runWith(t, trafficPages(api.TrafficListData{Accounts: "all", Unit: "hour"}), true, caller.Person, "connection", "traffic", "list")
	if r.stdout != "No traffic in this range: Zoyya counts the bytes of each program once zoyyad runs.\n" {
		t.Fatalf("%q", r.stdout)
	}
}

// Pages go on past the rows read, up to --limit, and say what is left out.
func TestConnectionTrafficReadsPagesUpToTheLimit(t *testing.T) {
	row := api.TrafficRow{At: "2026-12-01T09:00:00Z", UpBytes: 1}
	d := trafficPages(
		api.TrafficListData{Accounts: "all", Unit: "hour", Rows: []api.TrafficRow{row, row}, More: true},
		api.TrafficListData{Accounts: "all", Unit: "hour", Rows: []api.TrafficRow{row}, More: true})
	r := runWith(t, d, true, caller.Person, "connection", "traffic", "list", "-n", "3")
	if r.code != 0 || len(d.reqs) != 2 {
		t.Fatalf("exit %d, %d requests: %s", r.code, len(d.reqs), r.stderr)
	}
	if a := trafficArgsOf(t, d.reqs[1]); a.Offset != 2 || a.Limit != 1 {
		t.Fatalf("second page args %+v", a)
	}
	if !strings.Contains(r.stdout, "The first 3 are shown; --limit 0 shows every one.\n") {
		t.Fatalf("%s", r.stdout)
	}
}

func TestConnectionTrafficRefusesBadFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--group", "server"},
		{"--since", "yesterday"},
		{"--since", "1h", "--until", "2h"},
		{"-n", "-1"},
	} {
		d := trafficPages()
		r := runWith(t, d, true, caller.Person, append([]string{"connection", "traffic", "list"}, args...)...)
		if r.code == 0 || len(d.reqs) != 0 {
			t.Errorf("%v: exit %d, %d requests", args, r.code, len(d.reqs))
		}
	}
}

func TestByteSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 30: "5.0 GiB", 3 << 50: "3072.0 TiB"} {
		if got := byteSize(n); got != want {
			t.Errorf("byteSize(%d) = %q; want %q", n, got, want)
		}
	}
}
