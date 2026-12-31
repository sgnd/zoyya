package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

func crow(id int64, program, host, ip string) api.ConnectionRow {
	source := "dns"
	if host == "" {
		source = "unknown"
	}
	return api.ConnectionRow{ID: id, SeenAt: "2026-12-01T09:00:00Z", Account: "1000", Program: program,
		Proof: "proven", Parents: []string{"/usr/bin/bash"}, Direction: "out", Host: host, HostSource: source,
		IP: ip, Port: 443, Protocol: "tcp", Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
}

// listArgsOf reads the arguments of a request of connection list.
func listArgsOf(t *testing.T, req api.Request) api.ConnectionListArgs {
	t.Helper()
	var a api.ConnectionListArgs
	dec := json.NewDecoder(bytes.NewReader(req.Args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("args %s: %v", req.Args, err)
	}
	return a
}

// pages answers connection list with the pages given, in turn, and keeps
// the requests.
func pages(ps ...api.ConnectionListData) *daemonStub {
	i := 0
	return &daemonStub{answer: func(req api.Request) (api.Response, error) {
		if i >= len(ps) {
			return api.Response{}, errors.New("no more pages in the stub")
		}
		p := ps[i]
		i++
		if p.Connections == nil {
			p.Connections = []api.ConnectionRow{}
		}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: p}}, nil
	}}
}

func TestConnectionListSendsTheFlagsAsArguments(t *testing.T) {
	var d *daemonStub
	for _, now := range clocks {
		d = pages(api.ConnectionListData{Accounts: "all"})
		until, sent := tomorrowAt10(now)
		r := runAt(t, d, now, "connection", "list", "--since", "2h", "--until", until,
			"--direction", "outgoing", "--find", "Example", "--focus", "curl")
		if r.code != 0 {
			t.Fatalf("at %v: exit %d %s %s", now, r.code, r.stdout, r.stderr)
		}
		want := api.ConnectionListArgs{Since: now.Add(-2 * time.Hour).Format(time.RFC3339), Until: sent,
			Direction: "out", Find: "Example", Focus: "curl", HideSelf: true, Limit: defaultListLimit}
		if a := listArgsOf(t, d.reqs[0]); a != want || !strings.HasSuffix(a.Until, "T03:00:00Z") {
			t.Fatalf("at %v: args %+v\nwant %+v", now, a, want)
		}
	}
	if d.reqs[0].Command != "connection list" || d.reqs[0].DryRun {
		t.Fatalf("request %+v", d.reqs[0])
	}
	for flags, check := range map[string]func(api.ConnectionListArgs) bool{
		"--hide-self=false":    func(a api.ConnectionListArgs) bool { return !a.HideSelf },
		"--hide-self":          func(a api.ConnectionListArgs) bool { return a.HideSelf },
		"--direction=any":      func(a api.ConnectionListArgs) bool { return a.Direction == "" },
		"--direction=incoming": func(a api.ConnectionListArgs) bool { return a.Direction == "in" },
		"--limit=7":            func(a api.ConnectionListArgs) bool { return a.Limit == 7 },
		"-n=0":                 func(a api.ConnectionListArgs) bool { return a.Limit == pageRows },
		"--group=domain":       func(a api.ConnectionListArgs) bool { return a.Group == "domain" && a.Limit == defaultListLimit },
	} {
		d := pages(api.ConnectionListData{Accounts: "all"})
		if r := runWith(t, d, false, caller.Person, "connection", "list", flags); r.code != 0 || !check(listArgsOf(t, d.reqs[0])) {
			t.Errorf("%s: exit %d, args %s", flags, r.code, d.reqs[0].Args)
		}
	}
}

func TestConnectionListText(t *testing.T) {
	rows := []api.ConnectionRow{
		crow(41, "/usr/bin/curl", "www.example.com", "93.184.216.34"),
		crow(42, "/tmp/\x1b[31mevil\nname", "", "2001:db8::1"),
		crow(43, "unknown, no exec record (sh)", "tracker.example", "192.0.2.9"),
	}
	rows[2].HostSource = "unconfirmed"
	r := runWith(t, pages(api.ConnectionListData{Accounts: "own", Connections: rows, Last: 43}), true, caller.Person,
		"connection", "list")
	at := localTime("2026-12-01T09:00:00Z")
	want := "" +
		"ID      TIME                 DIR  PROTO  SERVER                             PROGRAM\n" +
		"41      " + at + "  out  tcp    www.example.com:443                /usr/bin/curl\n" +
		"42      " + at + "  out  tcp    [2001:db8::1]:443                  /tmp/?[31mevil?name\n" +
		"43      " + at + "  out  tcp    tracker.example:443 (unconfirmed)  unknown, no exec record (sh)\n" +
		"Only your account's connections are shown; with sudo, every account's.\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
}

func TestConnectionListTextWithNoRows(t *testing.T) {
	r := runWith(t, pages(api.ConnectionListData{Accounts: "all"}), true, caller.Person, "connection", "list")
	if r.code != 0 || r.stdout != "No connections yet: Zoyya lists each connection once zoyyad has seen it.\n" {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
	r = runWith(t, pages(api.ConnectionListData{Accounts: "all"}), true, caller.Person, "connection", "list", "--find", "x")
	if r.code != 0 || r.stdout != "No connection matches.\n" {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
	// python3 is a link to python3.12 on Ubuntu: a focus on the name a
	// person types finds nothing, and the answer says where to look.
	r = runWith(t, pages(api.ConnectionListData{Accounts: "all"}), true, caller.Person, "connection", "list", "--focus", "python3")
	want := "No connection matches.\nA program started through a link is listed under the file it runs: --find with its name finds it too.\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("a focus with no match: exit %d %q", r.code, r.stdout)
	}
}

func TestConnectionListJSON(t *testing.T) {
	r := runWith(t, pages(api.ConnectionListData{Accounts: "own", Connections: []api.ConnectionRow{crow(1, "/usr/bin/curl", "", "192.0.2.1")}, Last: 1}),
		false, caller.Script, "connection", "list")
	e := jsonOf(t, r)
	checkSnakeKeys(t, e.Data)
	var d listData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if r.code != 0 || !e.OK || d.Accounts != "own" || len(d.Connections) != 1 || d.Connections[0].Program != "/usr/bin/curl" || d.More {
		t.Fatalf("exit %d %+v", r.code, d)
	}
	if strings.Contains(string(e.Data), `"last"`) {
		t.Fatalf("the place of a follower is no part of the answer: %s", e.Data)
	}
}

// The newest rows come a page at a time, each below the one before, and are
// printed the oldest first; at the limit the answer says older rows match.
func TestConnectionListReadsPagesUpToTheLimit(t *testing.T) {
	d := pages(
		api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{crow(8, "/a", "", "192.0.2.1"), crow(9, "/a", "", "192.0.2.1")}, More: true, Last: 9},
		api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{crow(6, "/a", "", "192.0.2.1"), crow(7, "/a", "", "192.0.2.1")}, More: true, Last: 9},
	)
	r := runWith(t, d, false, caller.Script, "connection", "list", "--limit", "3")
	var got listData
	if err := decodeInto(r.stdout, &got); err != nil || r.code != 0 {
		t.Fatalf("exit %d %v", r.code, err)
	}
	var ids []int64
	for _, c := range got.Connections {
		ids = append(ids, c.ID)
	}
	if fmt.Sprint(ids) != "[6 7 8 9]" || !got.More {
		t.Fatalf("ids %v more %v", ids, got.More)
	}
	if a := listArgsOf(t, d.reqs[0]); a.Limit != 3 || a.Before != 0 {
		t.Fatalf("first page %+v", a)
	}
	if a := listArgsOf(t, d.reqs[1]); a.Limit != 1 || a.Before != 8 {
		t.Fatalf("second page %+v", a)
	}
	// No limit: every page, until one says there is no more.
	d = pages(
		api.ConnectionListData{Connections: []api.ConnectionRow{crow(3, "/a", "", "192.0.2.1")}, More: true},
		api.ConnectionListData{Connections: []api.ConnectionRow{crow(2, "/a", "", "192.0.2.1")}, More: true},
		api.ConnectionListData{Connections: []api.ConnectionRow{crow(1, "/a", "", "192.0.2.1")}},
	)
	r = runWith(t, d, true, caller.Person, "connection", "list", "--limit", "0")
	if r.code != 0 || len(d.reqs) != 3 || listArgsOf(t, d.reqs[2]).Before != 2 || strings.Contains(r.stdout, "--limit 0") {
		t.Fatalf("exit %d, %d requests\n%s", r.code, len(d.reqs), r.stdout)
	}
	if strings.Index(r.stdout, "\n1 ") > strings.Index(r.stdout, "\n3 ") {
		t.Fatalf("not the oldest first:\n%s", r.stdout)
	}
}

func TestConnectionListSaysWhenOlderRowsAreLeftOut(t *testing.T) {
	r := runWith(t, pages(api.ConnectionListData{Connections: []api.ConnectionRow{crow(9, "/a", "", "192.0.2.1")}, More: true}),
		true, caller.Person, "connection", "list", "-n", "1")
	if !strings.Contains(r.stdout, "The newest 1 are shown; --limit 0 shows every one.\n") {
		t.Fatalf("%s", r.stdout)
	}
}

func TestConnectionListRefusesBadFlags(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		has  string
	}{
		{[]string{"--group", "port"}, out.ExitUsage, "program, domain, server or country"},
		{[]string{"--group", "program,domain"}, out.ExitUsage, "program, domain, server or country"},
		{[]string{"--direction", "out"}, out.ExitUsage, "outgoing, incoming or any"},
		{[]string{"--since", "soon"}, out.ExitUsage, "--since takes"},
		{[]string{"--until", "1h", "--since", "30m"}, out.ExitUsage, "--until is before --since"},
		{[]string{"--limit", "-1"}, out.ExitUsage, "--limit takes"},
		{[]string{"--limit", "ten"}, out.ExitUsage, "--limit takes"},
		{[]string{"--limit", "100000001"}, out.ExitUsage, "--limit takes"},
		{[]string{"--follow", "--group", "program"}, out.ExitUsage, "--follow"},
		{[]string{"--follow", "--until", "1h"}, out.ExitUsage, "--follow"},
		{[]string{"curl"}, out.ExitUsage, "no name"},
	} {
		d := pages()
		r := runWith(t, d, true, caller.Person, append([]string{"connection", "list"}, tt.args...)...)
		if r.code != tt.code || !strings.Contains(r.stderr, tt.has) || len(d.reqs) != 0 {
			t.Errorf("%v: exit %d, %d requests, stderr %q", tt.args, r.code, len(d.reqs), r.stderr)
		}
	}
}

func TestConnectionListPassesTheDaemonsRefusal(t *testing.T) {
	r := runWith(t, refuses(out.NotBuilt, "--group: Coming soon", "list without it"),
		true, caller.Person, "connection", "list", "--group", "program")
	if r.code != out.ExitError || !strings.Contains(r.stderr, "Coming soon") {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
	r = runWith(t, down(errors.New("connection refused")), true, caller.Person, "connection", "list")
	if r.code != out.ExitUnreachable || !strings.Contains(r.stderr, "SERVICE_UNREACHABLE") {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
}

func TestConnectionListGroups(t *testing.T) {
	d := pages(
		api.ConnectionListData{Accounts: "all", Group: "domain", More: true,
			Groups: []api.ConnectionGroup{{Key: "example.com", Count: 1200, LastSeenAt: "2026-12-01T09:00:00Z",
				LastVerdict: "deny", LastDecidedBy: "rule"}}},
		api.ConnectionListData{Accounts: "all", Group: "domain",
			Groups: []api.ConnectionGroup{{Key: "bad\x07.example", Count: 3, LastSeenAt: "2026-12-01T09:00:00Z"}}},
	)
	r := runWith(t, d, true, caller.Person, "connection", "list", "--group", "domain")
	at := localTime("2026-12-01T09:00:00Z")
	// A group a zoyyad before last_verdict sent shows a dash.
	want := "" +
		"CONNECTIONS  LAST SEEN            LAST VERDICT   DOMAIN\n" +
		"       1200  " + at + "  deny by rule   example.com\n" +
		"          3  " + at + "  -              bad?.example\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
	if a := listArgsOf(t, d.reqs[1]); a.Offset != 1 || a.Group != "domain" {
		t.Fatalf("second page %+v", a)
	}
}

// A country view names where its data comes from (CC BY 4.0 asks for the
// credit where results show) and what a country means, in text and JSON.
func TestConnectionListGroupByCountry(t *testing.T) {
	page := api.ConnectionListData{Accounts: "all", Group: "country",
		Groups: []api.ConnectionGroup{{Key: "US", Count: 4, LastSeenAt: "2026-12-01T09:00:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
			{Key: "unknown", Count: 2, LastSeenAt: "2026-12-01T09:00:00Z", LastVerdict: "held", LastDecidedBy: "fail"}}}
	r := runWith(t, pages(page), true, caller.Person, "connection", "list", "--group", "country")
	at := localTime("2026-12-01T09:00:00Z")
	want := "" +
		"CONNECTIONS  LAST SEEN            LAST VERDICT   COUNTRY\n" +
		"          4  " + at + "  allow by mode  US\n" +
		"          2  " + at + "  held by fail   unknown\n" +
		"A country is where an address is registered or routed, not where a person is.\n" +
		"IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
	r = runWith(t, pages(page), true, caller.Person, "connection", "list", "--group", "country", "-o", "json")
	if r.code != 0 || !strings.Contains(r.stdout, `"credit":"IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"`) {
		t.Fatalf("json: %s", r.stdout)
	}
	// Other groupings carry no credit.
	page.Group = "domain"
	r = runWith(t, pages(page), true, caller.Person, "connection", "list", "--group", "domain", "-o", "json")
	if strings.Contains(r.stdout, "credit") || strings.Contains(r.stdout, "DB-IP") {
		t.Fatalf("domain: %s", r.stdout)
	}
}

// follower is a daemon that answers the first read with first, each read
// of a follower with the next page of follow, and cancels the follow once
// every page was given.
type follower struct {
	mu     sync.Mutex
	first  api.ConnectionListData
	follow []api.ConnectionListData
	reqs   []api.ConnectionListArgs
	cancel context.CancelFunc
}

func (f *follower) do(_ context.Context, req api.Request) (api.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var a api.ConnectionListArgs
	_ = json.Unmarshal(req.Args, &a)
	f.reqs = append(f.reqs, a)
	d := f.first
	if a.Follow {
		if len(f.follow) == 0 {
			f.cancel()
			d = api.ConnectionListData{Last: a.After}
		} else {
			d, f.follow = f.follow[0], f.follow[1:]
		}
	}
	if d.Connections == nil {
		d.Connections = []api.ConnectionRow{}
	}
	return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: d}}, nil
}

// runFollow runs connection list --follow against f, with a context that
// ends when f has given its last page, as Ctrl-C would end it.
func runFollow(t *testing.T, f *follower, w io.Writer, terminal bool, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	var e bytes.Buffer
	env := Env{Stdout: w, Stderr: &e, Version: "9.9.9", StdoutIsTerminal: terminal, Daemon: f.do,
		Caller:    func() caller.Caller { return caller.Caller{Kind: caller.Person} },
		Interrupt: func(context.Context) (context.Context, context.CancelFunc) { return ctx, cancel }}
	done := make(chan int, 1)
	go func() { done <- Run(append([]string{"connection", "list", "--follow"}, args...), env) }()
	select {
	case code := <-done:
		return code, e.String()
	case <-time.After(20 * time.Second):
		t.Fatal("the follow did not end")
		return 0, ""
	}
}

// A follower prints the newest rows, then each new row, oldest first, and
// goes on from the last row of a page that says more, else from the
// highest id of the log; Ctrl-C ends it with exit 0.
func TestConnectionListFollow(t *testing.T) {
	f := &follower{
		first: api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{crow(5, "/usr/bin/curl", "example.com", "192.0.2.1")}, Last: 5},
		follow: []api.ConnectionListData{
			{Connections: []api.ConnectionRow{crow(6, "/usr/bin/wget", "", "192.0.2.2")}, More: true, Last: 9},
			{Connections: []api.ConnectionRow{crow(7, "/usr/bin/ssh", "", "192.0.2.3")}, Last: 9},
			{Last: 9},
		},
	}
	var o bytes.Buffer
	code, stderr := runFollow(t, f, &o, true)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(o.String()), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "ID ") || !strings.HasPrefix(lines[1], "5 ") ||
		!strings.HasPrefix(lines[2], "6 ") || !strings.HasPrefix(lines[3], "7 ") {
		t.Fatalf("output:\n%s", o.String())
	}
	var afters []int64
	for _, a := range f.reqs[1:] {
		if !a.Follow || a.Before != 0 || !a.HideSelf {
			t.Fatalf("a follower's request %+v", a)
		}
		afters = append(afters, a.After)
	}
	if fmt.Sprint(afters) != "[5 6 9 9]" {
		t.Fatalf("after %v", afters)
	}
}

// A follower's text keeps its columns in line whatever servers come later:
// the column takes its widest, and a longer server is cut to it.
func TestConnectionListFollowTextKeepsItsColumns(t *testing.T) {
	long := strings.Repeat("a", 70) + ".example"
	f := &follower{
		first:  api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{crow(1, "/a", "", "192.0.2.1")}, Last: 1},
		follow: []api.ConnectionListData{{Connections: []api.ConnectionRow{crow(2, "/b", "host.example", "192.0.2.2"), crow(3, "/c", long, "192.0.2.3")}, Last: 3}},
	}
	var o bytes.Buffer
	if code, stderr := runFollow(t, f, &o, true); code != 0 || stderr != "" {
		t.Fatalf("exit %d %q", code, stderr)
	}
	lines := strings.Split(strings.TrimRight(o.String(), "\n"), "\n")
	at := strings.Index(lines[0], "PROGRAM")
	for i, want := range []string{"/a", "/b", "/c"} {
		if strings.Index(lines[i+1], want) != at {
			t.Fatalf("line %d: the program is not under its heading:\n%s", i+1, o.String())
		}
	}
	if !strings.Contains(lines[3], strings.Repeat("a", 57)+"...") {
		t.Fatalf("the long server is not cut: %q", lines[3])
	}
}

// In JSON a follower prints each row as an envelope of its own, then one
// envelope with no rows at the end.
func TestConnectionListFollowJSON(t *testing.T) {
	f := &follower{
		first:  api.ConnectionListData{Accounts: "own", Connections: []api.ConnectionRow{crow(1, "/a", "", "192.0.2.1")}, Last: 1},
		follow: []api.ConnectionListData{{Connections: []api.ConnectionRow{crow(2, "/b", "", "192.0.2.1")}, Last: 2}},
	}
	var o bytes.Buffer
	code, stderr := runFollow(t, f, &o, false)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(o.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), o.String())
	}
	for i, want := range []string{"/a", "/b"} {
		e := decode(t, lines[i])
		var r api.ConnectionRow
		if err := json.Unmarshal(e.Data, &r); err != nil || !e.OK || r.Program != want {
			t.Fatalf("line %d: %s", i, lines[i])
		}
	}
	var end listData
	if err := decodeInto(lines[2], &end); err != nil || len(end.Connections) != 0 || end.Accounts != "own" {
		t.Fatalf("the end: %s", lines[2])
	}
}

// failAfter is a writer whose reader goes away after n writes.
type failAfter struct{ n int }

func (w *failAfter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("broken pipe")
	}
	w.n--
	return len(p), nil
}

// A reader that goes away ends the follower at its next write: it asks
// zoyyad nothing more.
func TestConnectionListFollowEndsWhenTheOutputCloses(t *testing.T) {
	f := &follower{
		first: api.ConnectionListData{Connections: []api.ConnectionRow{crow(1, "/a", "", "192.0.2.1")}, Last: 1},
		follow: []api.ConnectionListData{
			{Connections: []api.ConnectionRow{crow(2, "/b", "", "192.0.2.1")}, Last: 2},
			{Connections: []api.ConnectionRow{crow(3, "/c", "", "192.0.2.1")}, Last: 3},
			{Connections: []api.ConnectionRow{crow(4, "/d", "", "192.0.2.1")}, Last: 4},
		},
	}
	code, stderr := runFollow(t, f, &failAfter{n: 2}, true) // the heading and one row
	if code != out.ExitError || !strings.Contains(stderr, "the output was closed") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if len(f.reqs) != 2 {
		t.Fatalf("%d requests after the output closed", len(f.reqs))
	}
}

// A zoyyad that goes away while a follower waits ends the follow with its
// error.
func TestConnectionListFollowEndsWhenZoyyadGoesAway(t *testing.T) {
	n := 0
	d := &daemonStub{answer: func(req api.Request) (api.Response, error) {
		n++
		if n > 1 {
			return api.Response{}, errors.New("connection refused")
		}
		data := api.ConnectionListData{Connections: []api.ConnectionRow{}, Last: 3}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: data}}, nil
	}}
	r := runWith(t, d, true, caller.Person, "connection", "list", "--follow")
	if r.code != out.ExitUnreachable || !strings.Contains(r.stderr, "SERVICE_UNREACHABLE") {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
}

// Ctrl-C while the follower waits for new rows ends it at once.
func TestConnectionListFollowEndsOnCtrlCWhileItWaits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	asked := 0
	d := func(_ context.Context, req api.Request) (api.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if asked == 2 {
			// The follower now waits a second before it asks again.
			time.AfterFunc(50*time.Millisecond, cancel)
		}
		data := api.ConnectionListData{Connections: []api.ConnectionRow{}, Last: 3}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: data}}, nil
	}
	var o, e bytes.Buffer
	env := Env{Stdout: &o, Stderr: &e, Version: "9.9.9", StdoutIsTerminal: true, Daemon: d,
		Interrupt: func(context.Context) (context.Context, context.CancelFunc) { return ctx, cancel }}
	start := time.Now()
	code := Run([]string{"connection", "list", "--follow"}, env)
	if code != 0 || time.Since(start) > followEvery || asked != 2 {
		t.Fatalf("exit %d after %v, %d requests, stderr %q", code, time.Since(start), asked, e.String())
	}
}

func connectionShowAnswer() api.ConnectionShowData {
	r := crow(12, "/usr/bin/curl", "api.example.com", "93.184.216.35")
	r.HostSource = "unconfirmed"
	return api.ConnectionShowData{Accounts: "all", Connection: &r, Program: api.ProgramData{
		Program: "/usr/bin/curl", Proof: "proven", Name: "/usr/bin/curl", Connections: 15,
		FirstSeenAt: "2026-12-01T09:00:00Z", LastSeenAt: "2026-12-01T09:00:00Z", Accounts: 2, ServerCount: 3,
		Servers: []api.ServerData{
			{Host: "example.com", Port: 443, Protocol: "tcp", Count: 12, LastSeenAt: "2026-12-01T09:00:00Z"},
			{IP: "2001:db8::1", Port: 53, Protocol: "udp", Count: 2, LastSeenAt: "2026-12-01T09:00:00Z"},
		},
		Hashes: []api.HashData{{SHA256: strings.Repeat("ab", 32), Count: 12}, {Count: 3}},
		Newest: &r,
	}}
}

func TestConnectionShowText(t *testing.T) {
	d := okData(connectionShowAnswer())
	r := runWith(t, d, true, caller.Person, "connection", "show", "12")
	at := localTime("2026-12-01T09:00:00Z")
	want := "" +
		"Connection 12\n" +
		"time       " + at + " (2026-12-01T09:00:00Z)\n" +
		"account    1000\n" +
		"program    /usr/bin/curl\n" +
		"parents    /usr/bin/bash\n" +
		"direction  outgoing\n" +
		"protocol   tcp\n" +
		"address    93.184.216.35 port 443\n" +
		"host       api.example.com (from a DNS answer, not confirmed)\n" +
		"verdict    allow, decided by mode (mode silent-allow)\n" +
		"\n" +
		"Program /usr/bin/curl\n" +
		"proof        proven: the file at this path is the file the kernel ran\n" +
		"hash         sha256 " + strings.Repeat("ab", 32) + ", 12 connections\n" +
		"             not hashed (yet), 3 connections\n" +
		"connections  15, from " + at + " to " + at + "\n" +
		"accounts     2\n" +
		"parents      /usr/bin/bash (of the newest connection)\n" +
		"servers      3\n" +
		"  CONNECTIONS  LAST SEEN            PROTO  SERVER\n" +
		"           12  " + at + "  tcp    example.com:443\n" +
		"            2  " + at + "  udp    [2001:db8::1]:53\n" +
		"  and 1 more\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
	var a api.ConnectionShowArgs
	if err := json.Unmarshal(d.reqs[0].Args, &a); err != nil || a.Name != "12" || d.reqs[0].Command != "connection show" {
		t.Fatalf("request %+v", d.reqs[0])
	}
}

// Each proof and each reason a program can be unknown for has its words.
func TestConnectionShowSaysWhyAProgramIsUnknown(t *testing.T) {
	for reason, want := range map[string]string{
		"no_exec_record":     "unknown: the kernel holds no record of the program the process ran",
		"executable_changed": "unknown: the process pointed its executable at another file",
		"exec_since_connect": "unknown: the process ran another program after it connected",
		"exec_record_lost":   "unknown: a record of what the process ran may have been lost",
		"process_changed":    "unknown: the process runs another file than the kernel recorded",
		"not_known":          "unknown: the process had ended, or nothing more was recorded",
		"a_newer_reason":     "unknown: a_newer_reason",
	} {
		d := connectionShowAnswer()
		d.Connection = nil
		d.Program.Proof, d.Program.Reason, d.Program.Program = "unknown", reason, "unknown (sh)"
		r := runWith(t, okData(d), true, caller.Person, "connection", "show", "sh")
		if r.code != 0 || !strings.Contains(r.stdout, "proof        "+want) || strings.Contains(r.stdout, "Connection ") {
			t.Errorf("%s:\n%s", reason, r.stdout)
		}
	}
	d := connectionShowAnswer()
	d.Program.Proof = "not_on_host"
	r := runWith(t, okData(d), true, caller.Person, "connection", "show", "12")
	if !strings.Contains(r.stdout, "not proven: the process showed this path") {
		t.Errorf("not on the host:\n%s", r.stdout)
	}
}

func TestConnectionShowEscapesWhatItPrints(t *testing.T) {
	d := connectionShowAnswer()
	d.Connection.Host = "evil\x1b]0;title\x07.example"
	d.Connection.Parents = []string{"/bin/\x1b[2Jsh"}
	d.Program.Program = "/tmp/\x1b[31mx"
	r := runWith(t, okData(d), true, caller.Person, "connection", "show", "12")
	if strings.ContainsRune(r.stdout, '\x1b') || strings.ContainsRune(r.stdout, '\x07') {
		t.Fatalf("raw control characters in the output: %q", r.stdout)
	}
}

func TestConnectionShowJSONAndErrors(t *testing.T) {
	r := runWith(t, okData(connectionShowAnswer()), false, caller.Script, "connection", "show", "12")
	e := jsonOf(t, r)
	checkSnakeKeys(t, e.Data)
	var d api.ConnectionShowData
	if err := json.Unmarshal(e.Data, &d); err != nil || r.code != 0 || d.Program.Connections != 15 || d.Connection.ID != 12 {
		t.Fatalf("exit %d %+v %v", r.code, d, err)
	}
	for _, args := range [][]string{{}, {"12", "13"}, {"--", "12"}} {
		r := runWith(t, okData(connectionShowAnswer()), true, caller.Person, append([]string{"connection", "show"}, args...)...)
		if r.code != out.ExitUsage || !strings.Contains(r.stderr, "one connection or program") {
			t.Errorf("%v: exit %d %q", args, r.code, r.stderr)
		}
	}
	r = runWith(t, refuses(out.ConnectionNotFound, "there is no connection 99", "run `zoyya connection list`"),
		true, caller.Person, "connection", "show", "99")
	if r.code != out.ExitNotFound || !strings.Contains(r.stderr, "CONNECTION_NOT_FOUND") {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
	r = runWith(t, refuses(out.ProgramInvalid, "2 programs are named \"curl\"", `name one by its path: "/usr/bin/curl", "/usr/local/bin/curl"`),
		true, caller.Person, "connection", "show", "curl")
	if r.code != out.ExitUsage || !strings.Contains(r.stderr, "/usr/local/bin/curl") {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
}

// A row a rule denied names the rule, and the list ends with how to undo
// it; connection show gives the commands for that rule.
func TestDeniedLinesNameTheRuleAndTheUndo(t *testing.T) {
	denied := crow(7, "/usr/bin/curl", "tracker.example", "192.0.2.9")
	denied.Verdict, denied.DecidedBy, denied.RuleOrigin, denied.RuleNumber = "deny", "rule", "local", 3
	r := runWith(t, pages(api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{denied}, Last: 7}), true, caller.Person,
		"connection", "list")
	if !strings.Contains(r.stdout, "/usr/bin/curl  [denied by rule 3]\n") ||
		!strings.Contains(r.stdout, "then `sudo zoyya rule remove N`.\n") {
		t.Fatalf("list %q", r.stdout)
	}
	d := connectionShowAnswer()
	d.Connection.Verdict, d.Connection.DecidedBy, d.Connection.RuleOrigin, d.Connection.RuleNumber = "deny", "rule", "local", 3
	r = runWith(t, okData(d), true, caller.Person, "connection", "show", "41")
	if !strings.Contains(r.stdout, "deny, denied by rule 3 (mode") ||
		!strings.Contains(r.stdout, "`zoyya rule show 3`") || !strings.Contains(r.stdout, "`sudo zoyya rule remove 3`") {
		t.Fatalf("show %q", r.stdout)
	}
	d.Connection.RuleOrigin = "managed"
	r = runWith(t, okData(d), true, caller.Person, "connection", "show", "41")
	if strings.Contains(r.stdout, "rule remove") || !strings.Contains(r.stdout, "denied by managed rule 3") {
		t.Fatalf("managed %q", r.stdout)
	}
}

// A row whose every connect sent nothing is marked as an address check in
// the list and in show, and keeps address_check in JSON; another row has no
// mark and no such key.
func TestAddressCheckIsMarked(t *testing.T) {
	check := crow(8, "/usr/bin/curl", "", "2001:db8::1")
	check.Protocol, check.AddressCheck = "udp", true
	plainRow := crow(9, "/usr/bin/curl", "example.com", "192.0.2.1")
	r := runWith(t, pages(api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{check, plainRow}, Last: 9}), true, caller.Person,
		"connection", "list")
	if !strings.Contains(r.stdout, "/usr/bin/curl  [address check]\n") || strings.Count(r.stdout, "[address check]") != 1 {
		t.Fatalf("list %q", r.stdout)
	}
	r = runWith(t, pages(api.ConnectionListData{Accounts: "all", Connections: []api.ConnectionRow{check, plainRow}, Last: 9}), false, caller.Script,
		"connection", "list")
	if e := jsonOf(t, r); strings.Count(string(e.Data), `"address_check":true`) != 1 || strings.Contains(string(e.Data), `"address_check":false`) {
		t.Fatalf("json %s", e.Data)
	}
	d := connectionShowAnswer()
	d.Connection.AddressCheck = true
	r = runWith(t, okData(d), true, caller.Person, "connection", "show", "12")
	if !strings.Contains(r.stdout, "\nsent       nothing: the socket closed unused, as glibc does to sort the addresses of a name\n") {
		t.Fatalf("show %q", r.stdout)
	}
}

// --denied alone counts the denied connections per program and server; with
// --group it counts by that, and with --follow it lists the rows.
func TestConnectionListDenied(t *testing.T) {
	page := api.ConnectionListData{Accounts: "all", Group: "program-server", Groups: []api.ConnectionGroup{
		{Key: "/usr/bin/curl tracker.example", Program: "/usr/bin/curl", Server: "tracker.example", Count: 12,
			LastSeenAt: "2026-12-01T09:00:00Z", LastVerdict: "deny", LastDecidedBy: "rule", LastID: 41},
		{Key: "/usr/bin/nc 192.0.2.9", Program: "/usr/bin/nc", Server: "192.0.2.9", Count: 1,
			LastSeenAt: "2026-12-01T09:00:00Z", LastVerdict: "ask", LastDecidedBy: "rule", LastID: 7}}}
	d := pages(page)
	r := runWith(t, d, true, caller.Person, "connection", "list", "--denied")
	at := localTime("2026-12-01T09:00:00Z")
	want := "" +
		"CONNECTIONS  LAST SEEN            LAST VERDICT   LAST ID  SERVER           PROGRAM\n" +
		"         12  " + at + "  deny by rule   41       tracker.example  /usr/bin/curl\n" +
		"          1  " + at + "  ask by rule    7        192.0.2.9        /usr/bin/nc\n" +
		"`zoyya connection show ID` with a last ID says what denied it.\n"
	if r.code != 0 || r.stdout != want {
		t.Fatalf("exit %d\n%s\nwant\n%s", r.code, r.stdout, want)
	}
	if a := listArgsOf(t, d.reqs[0]); !a.Denied || a.Group != "program-server" {
		t.Fatalf("asked %+v", a)
	}
	d = pages(api.ConnectionListData{Accounts: "all", Group: "program"})
	r = runWith(t, d, true, caller.Person, "connection", "list", "--denied", "--group", "program")
	if a := listArgsOf(t, d.reqs[0]); !a.Denied || a.Group != "program" || r.stdout != "No denied connection matches.\n" {
		t.Fatalf("asked %+v\n%s", a, r.stdout)
	}
	f := &follower{}
	if code, stderr := runFollow(t, f, io.Discard, true, "--denied"); code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	for _, a := range f.reqs {
		if !a.Denied || a.Group != "" {
			t.Fatalf("a follower asked %+v", a)
		}
	}
	// Without the flag nothing is left out.
	d = pages(api.ConnectionListData{Accounts: "all"})
	runWith(t, d, true, caller.Person, "connection", "list")
	if a := listArgsOf(t, d.reqs[0]); a.Denied || a.Group != "" {
		t.Fatalf("asked %+v", a)
	}
}
