//go:build linux || darwin

package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/geo"
	"github.com/sgnd/zoyya/internal/geo/geotest"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

const self = "/usr/libexec/zoyya/zoyyad"

// t0 is the time of the first row of these tests.
var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func connOf(minutes int, account, path, host, ip string, port uint16) store.Connection {
	source := "dns"
	if host == "" {
		source = "unknown"
	}
	return store.Connection{SeenAt: t0.Add(time.Duration(minutes) * time.Minute), Account: account,
		Program: store.Program{Path: path}, Parents: []string{"/usr/bin/bash"}, Direction: "out", Host: host,
		HostSource: source, IP: ip, Port: port, Protocol: "tcp", Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
}

// logged fills the log of f with cs, in order, and waits until they are on
// disk.
func logged(t *testing.T, f *fx, cs ...store.Connection) {
	t.Helper()
	n := f.log.Stats().Written
	for _, c := range cs {
		f.log.Observe(c)
	}
	waitWritten(t, f.log, n+uint64(len(cs)), 30*time.Second)
}

// sampleLog is a log of two accounts, root and zoyyad's own lookups.
func sampleLog(t *testing.T, settings string) *fx {
	t.Helper()
	f := newFx(t, fxOpts{settings: settings})
	logged(t, f,
		connOf(0, "1000", "/usr/bin/curl", "www.example.com", "93.184.216.34", 443),           // 1
		connOf(1, "1001", "/usr/bin/wget", "example.org", "93.184.216.40", 80),                // 2
		connOf(2, "0", self, "", "127.0.0.53", 53),                                            // 3
		connOf(3, "1000", "/usr/bin/curl", "api.example.com", "93.184.216.35", 443),           // 4
		connOf(4, "1000", "unknown, ran exec since it connected (bash)", "", "192.0.2.7", 22), // 5
		connOf(5, "1000", "/usr/local/bin/curl", "example.co.uk", "198.51.100.1", 443),        // 6
	)
	return f
}

func listReq(args api.ConnectionListArgs, agent bool) api.Request {
	b, _ := json.Marshal(args)
	return withArgs("connection list", agent, string(b))
}

func showReq(name string) api.Request {
	b, _ := json.Marshal(api.ConnectionShowArgs{Name: name})
	return withArgs("connection show", false, string(b))
}

func listOf(t *testing.T, h *harness, args api.ConnectionListArgs) api.ConnectionListData {
	t.Helper()
	resp := h.mustCall(listReq(args, false))
	checkSnakeKeys(t, resp.Data)
	return decodeData[api.ConnectionListData](t, resp)
}

func rowIDs(rows []api.ConnectionRow) []int64 {
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

// Root reads every account's connections, the oldest first; another
// account reads its own.
func TestConnectionListIsTheCallersOwnUnlessRoot(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	d := listOf(t, h, api.ConnectionListArgs{})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 6}) || d.Accounts != api.AccountsAll || d.More || d.Last != 6 {
		t.Fatalf("root: %v accounts=%s more=%v last=%d", got, d.Accounts, d.More, d.Last)
	}
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(1001) }), nil)
	d = listOf(t, h, api.ConnectionListArgs{})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{2}) || d.Accounts != api.AccountsOwn {
		t.Fatalf("1001: %v accounts=%s", got, d.Accounts)
	}
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(4242) }), nil)
	d = listOf(t, h, api.ConnectionListArgs{})
	if len(d.Connections) != 0 || d.Connections == nil || d.Last != 6 {
		t.Fatalf("an account with no rows: %+v", d)
	}
}

// A row says the proof of its program as words, and every field reaches
// the answer.
func TestConnectionListRowsCarryTheProof(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	d := listOf(t, h, api.ConnectionListArgs{})
	want := api.ConnectionRow{ID: 5, SeenAt: "2026-12-01T09:04:00Z", Account: "1000",
		Program: "unknown, ran exec since it connected (bash)", Proof: "unknown", Reason: "exec_since_connect",
		Parents: []string{"/usr/bin/bash"}, Direction: "out", HostSource: "unknown", IP: "192.0.2.7", Port: 22,
		Protocol: "tcp", Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
	if fmt.Sprint(d.Connections[4]) != fmt.Sprint(want) {
		t.Fatalf("row 5 %+v\nwant  %+v", d.Connections[4], want)
	}
	if r := d.Connections[0]; r.Proof != "proven" || r.Reason != "" || r.Host != "www.example.com" || r.HostSource != "dns" {
		t.Fatalf("row 1 %+v", r)
	}
}

func TestConnectionListHidesZoyyadsOwn(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(func(c *Config) { c.Self = self }), nil)
	if got := rowIDs(listOf(t, h, api.ConnectionListArgs{HideSelf: true}).Connections); slices.Contains(got, 3) || len(got) != 5 {
		t.Fatalf("hidden: %v", got)
	}
	if got := rowIDs(listOf(t, h, api.ConnectionListArgs{}).Connections); !slices.Contains(got, 3) {
		t.Fatalf("shown: %v", got)
	}
	// zoyyad that does not know its own path hides nothing.
	h = start(t, f.config(nil), nil)
	if got := rowIDs(listOf(t, h, api.ConnectionListArgs{HideSelf: true}).Connections); !slices.Contains(got, 3) {
		t.Fatalf("no self: %v", got)
	}
}

// agent-read off stops an agent, and a caller that may be one, from
// reading; show-other-users on lets a person or script of another account
// read every account's, never an agent.
func TestConnectionListFollowsAgentReadAndShowOtherUsers(t *testing.T) {
	f := sampleLog(t, "agent-read = \"off\"\nshow-other-users = \"on\"\n")
	user := func(c *Config) { c.PeerOf = asUID(1000) }
	h := start(t, f.config(user), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, true)), out.ServiceDenied)
	wantCode(t, h.mustCall(withArgs("connection show", true, `{"name":"1"}`)), out.ServiceDenied)
	if d := listOf(t, h, api.ConnectionListArgs{}); d.Accounts != api.AccountsAll || len(d.Connections) != 6 {
		t.Fatalf("a script with show-other-users: %s %v", d.Accounts, rowIDs(d.Connections))
	}
	// No look at the caller's processes: unknown, which may be an agent.
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000); c.Ancestors = nil }), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), out.ServiceDenied)

	f = sampleLog(t, "show-other-users = \"on\"\n")
	h = start(t, f.config(user), nil)
	d := decodeData[api.ConnectionListData](t, h.mustCall(listReq(api.ConnectionListArgs{}, true)))
	if d.Accounts != api.AccountsOwn || !slices.Equal(rowIDs(d.Connections), []int64{1, 4, 5, 6}) {
		t.Fatalf("an agent with show-other-users: %s %v", d.Accounts, rowIDs(d.Connections))
	}
	h = start(t, f.config(nil), nil) // root
	d = decodeData[api.ConnectionListData](t, h.mustCall(listReq(api.ConnectionListArgs{}, true)))
	if d.Accounts != api.AccountsAll || len(d.Connections) != 6 {
		t.Fatalf("a root agent: %s %v", d.Accounts, rowIDs(d.Connections))
	}
}

func TestConnectionListFilters(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	for _, tt := range []struct {
		name string
		args api.ConnectionListArgs
		want []int64
	}{
		{"since", api.ConnectionListArgs{Since: "2026-12-01T09:04:00Z"}, []int64{5, 6}},
		{"since in another zone", api.ConnectionListArgs{Since: "2026-12-01T16:04:00+07:00"}, []int64{5, 6}},
		{"until", api.ConnectionListArgs{Until: "2026-12-01T09:01:00Z"}, []int64{1}},
		{"direction in", api.ConnectionListArgs{Direction: "in"}, []int64{}},
		{"find", api.ConnectionListArgs{Find: "EXAMPLE.ORG"}, []int64{2}},
		{"focus on a program", api.ConnectionListArgs{Focus: "curl"}, []int64{1, 4, 6}},
		{"focus on a domain", api.ConnectionListArgs{Focus: "example.com"}, []int64{1, 4}},
		{"focus on an address", api.ConnectionListArgs{Focus: "192.0.2.7"}, []int64{5}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := rowIDs(listOf(t, h, tt.args).Connections); !slices.Equal(got, tt.want) {
				t.Fatalf("%v, want %v", got, tt.want)
			}
		})
	}
}

// Pages go on below the first row, a follower above the last; each page is
// the oldest first.
func TestConnectionListPages(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	d := listOf(t, h, api.ConnectionListArgs{Limit: 4})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{3, 4, 5, 6}) || !d.More {
		t.Fatalf("newest 4: %v more=%v", got, d.More)
	}
	d = listOf(t, h, api.ConnectionListArgs{Limit: 4, Before: d.Connections[0].ID})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{1, 2}) || d.More {
		t.Fatalf("below 3: %v more=%v", got, d.More)
	}
	d = listOf(t, h, api.ConnectionListArgs{Follow: true, After: 4})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{5, 6}) || d.More || d.Last != 6 {
		t.Fatalf("above 4: %v more=%v last=%d", got, d.More, d.Last)
	}
	logged(t, f, connOf(6, "1000", "/usr/bin/curl", "", "192.0.2.1", 1))
	d = listOf(t, h, api.ConnectionListArgs{Follow: true, After: d.Last})
	if got := rowIDs(d.Connections); !slices.Equal(got, []int64{7}) || d.Last != 7 {
		t.Fatalf("the follower's next read: %v last=%d", got, d.Last)
	}
}

// An answer stops at about 4 MiB of rows and says More, so a page of long
// rows still fits what the client reads; the follower goes on from the
// last row it got.
func TestConnectionListStopsAtTheBytesOfAPage(t *testing.T) {
	f := newFx(t, fxOpts{})
	// Rows near the largest the log keeps: a long path and long parents,
	// about 12 KB each, so 400 of them cross a page.
	const n = 400
	long := "/opt/" + strings.Repeat("p", store.MaxPath-10)
	var cs []store.Connection
	for i := range n {
		c := connOf(i, "1000", long, "", "192.0.2.1", uint16(i))
		c.Parents = []string{long[:4000], long[:4000]}
		cs = append(cs, c)
	}
	logged(t, f, cs...)
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(listReq(api.ConnectionListArgs{}, false))
	d := decodeData[api.ConnectionListData](t, resp)
	if !d.More || len(d.Connections) >= n || len(d.Connections) < 200 {
		t.Fatalf("%d rows more=%v", len(d.Connections), d.More)
	}
	if b, _ := json.Marshal(resp); len(b) > pageBytes+64<<10 {
		t.Fatalf("an answer of %d bytes", len(b))
	}
	if d.Connections[len(d.Connections)-1].ID != n {
		t.Fatalf("the page does not end at the newest row: %d", d.Connections[len(d.Connections)-1].ID)
	}
	seen := len(d.Connections)
	for before := d.Connections[0].ID; d.More; before = d.Connections[0].ID {
		d = listOf(t, h, api.ConnectionListArgs{Before: before})
		seen += len(d.Connections)
	}
	if seen != n {
		t.Fatalf("the pages hold %d rows, want %d", seen, n)
	}
	d = listOf(t, h, api.ConnectionListArgs{Follow: true})
	if !d.More || d.Connections[0].ID != 1 {
		t.Fatalf("a follower from the start: first %d more=%v", d.Connections[0].ID, d.More)
	}
}

func TestConnectionListGroups(t *testing.T) {
	f := sampleLog(t, "")
	denied := connOf(9, "1000", "/usr/bin/curl", "WWW.Example.COM", "93.184.216.34", 443)
	denied.Verdict, denied.DecidedBy, denied.RuleOrigin, denied.RuleNumber = "deny", "rule", "local", 1
	logged(t, f, denied)
	h := start(t, f.config(nil), nil)
	// A group's last verdict is its newest row's: the rule's deny at 09:09.
	g := func(key string, count int64, first, last string) api.ConnectionGroup {
		v, by := "allow", "mode"
		if last == "2026-12-01T09:09:00Z" {
			v, by = "deny", "rule"
		}
		return api.ConnectionGroup{Key: key, Count: count, FirstSeenAt: first, LastSeenAt: last, LastVerdict: v, LastDecidedBy: by}
	}
	for _, tt := range []struct {
		group string
		args  api.ConnectionListArgs
		want  []api.ConnectionGroup
	}{
		{"program", api.ConnectionListArgs{Focus: "curl"}, []api.ConnectionGroup{
			g("/usr/bin/curl", 3, "2026-12-01T09:00:00Z", "2026-12-01T09:09:00Z"),
			g("/usr/local/bin/curl", 1, "2026-12-01T09:05:00Z", "2026-12-01T09:05:00Z"),
		}},
		{"domain", api.ConnectionListArgs{}, []api.ConnectionGroup{
			g("example.com", 3, "2026-12-01T09:00:00Z", "2026-12-01T09:09:00Z"),
			g("127.0.0.53", 1, "2026-12-01T09:02:00Z", "2026-12-01T09:02:00Z"),
			g("192.0.2.7", 1, "2026-12-01T09:04:00Z", "2026-12-01T09:04:00Z"),
			g("example.co.uk", 1, "2026-12-01T09:05:00Z", "2026-12-01T09:05:00Z"),
			g("example.org", 1, "2026-12-01T09:01:00Z", "2026-12-01T09:01:00Z"),
		}},
		{"server", api.ConnectionListArgs{Focus: "example.com"}, []api.ConnectionGroup{
			g("www.example.com", 2, "2026-12-01T09:00:00Z", "2026-12-01T09:09:00Z"),
			g("api.example.com", 1, "2026-12-01T09:03:00Z", "2026-12-01T09:03:00Z"),
		}},
	} {
		t.Run(tt.group, func(t *testing.T) {
			tt.args.Group = tt.group
			d := listOf(t, h, tt.args)
			if d.Group != tt.group || fmt.Sprint(d.Groups) != fmt.Sprint(tt.want) || len(d.Connections) != 0 || d.More {
				t.Fatalf("%+v\nwant %+v", d, tt.want)
			}
		})
	}
	d := listOf(t, h, api.ConnectionListArgs{Group: "domain", Limit: 2})
	if len(d.Groups) != 2 || !d.More {
		t.Fatalf("limit 2: %+v", d)
	}
	d = listOf(t, h, api.ConnectionListArgs{Group: "domain", Limit: 2, Offset: 4})
	if len(d.Groups) != 1 || d.Groups[0].Key != "example.org" || d.More {
		t.Fatalf("offset 4: %+v", d)
	}
	d = listOf(t, h, api.ConnectionListArgs{Group: "domain", Offset: 99})
	if len(d.Groups) != 0 || d.More {
		t.Fatalf("offset past the end: %+v", d)
	}
}

func TestConnectionListGroupByCountry(t *testing.T) {
	db, err := geo.Parse(geotest.Bytes(map[string]string{"93.184.216.0/24": "US", "198.51.100.0/24": "GB"}))
	if err != nil {
		t.Fatal(err)
	}
	keys := func(d api.ConnectionListData) string {
		var k []string
		for _, g := range d.Groups {
			k = append(k, fmt.Sprintf("%s=%d", g.Key, g.Count))
		}
		return strings.Join(k, " ")
	}
	f := sampleLog(t, "")
	h := start(t, f.config(func(c *Config) { c.Countries = db }), nil)
	d := listOf(t, h, api.ConnectionListArgs{Group: "country"})
	if d.Group != "country" || keys(d) != "US=3 unknown=2 GB=1" || d.More {
		t.Fatalf("by country: %s %+v", keys(d), d)
	}
	if d := listOf(t, h, api.ConnectionListArgs{Group: "country", Limit: 1, Offset: 2}); keys(d) != "GB=1" || d.More {
		t.Fatalf("offset 2: %s", keys(d))
	}
	// Without the database every address is in the country unknown.
	h = start(t, sampleLog(t, "").config(nil), nil)
	if d := listOf(t, h, api.ConnectionListArgs{Group: "country"}); keys(d) != "unknown=6" {
		t.Fatalf("no database: %s", keys(d))
	}
}

func TestDoctorCountryDatabase(t *testing.T) {
	db, err := geo.Parse(geotest.Bytes(map[string]string{"93.184.216.0/24": "US"}))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		set    func(*Config)
		status string
		text   string
	}{
		"installed": {func(c *Config) { c.Countries = db }, api.CheckOK, "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0, data of 2026-12"},
		"missing":   {nil, api.CheckNotInstalled, "the country database is missing"},
		"damaged":   {func(c *Config) { c.CountriesProblem = errors.New("not a MaxMind DB file") }, api.CheckFail, "did not open: not a MaxMind DB file"},
	} {
		s := &Server{cfg: newFx(t, fxOpts{}).config(c.set)}
		got := s.checkCountries()
		if got.Name != "country database" || got.Status != c.status || !strings.Contains(got.Message, c.text) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestConnectionListRefusesBadArguments(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	for name, args := range map[string]string{
		"an unknown field":            `{"verdict":"deny"}`,
		"a time that is not RFC 3339": `{"since":"1h"}`,
		"until before since":          `{"since":"2026-12-02T00:00:00Z","until":"2026-12-01T00:00:00Z"}`,
		"an unknown direction":        `{"direction":"any"}`,
		"an unknown grouping":         `{"group":"port"}`,
		"a limit over a page":         `{"limit":10001}`,
		"a negative limit":            `{"limit":-1}`,
		"a negative row id":           `{"before":-1}`,
		"follow below a row":          `{"follow":true,"before":3}`,
		"after without follow":        `{"after":3}`,
		"a grouping that follows":     `{"group":"program","follow":true}`,
		"an offset without grouping":  `{"offset":2}`,
		"a long search":               `{"find":"` + strings.Repeat("a", store.MaxPath+1) + `"}`,
		"a string for a number":       `{"limit":"5"}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, h.mustCall(withArgs("connection list", false, args)), out.CodeUsage)
		})
	}
}

func TestConnectionCommandsWithALogThatDidNotOpen(t *testing.T) {
	f := newFx(t, fxOpts{noLog: true})
	h := start(t, f.config(func(c *Config) { c.Audit = nil; c.LogProblem = errors.New("disk full") }), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), out.LogFailed)
	wantCode(t, h.mustCall(showReq("1")), out.LogFailed)
	// No log meant at all: the commands are not served.
	h = start(t, f.config(func(c *Config) { c.Audit = nil }), nil)
	wantCode(t, h.mustCall(listReq(api.ConnectionListArgs{}, false)), out.NotBuilt)
}

func showOf(t *testing.T, h *harness, name string) api.ConnectionShowData {
	t.Helper()
	resp := h.mustCall(showReq(name))
	checkSnakeKeys(t, resp.Data)
	return decodeData[api.ConnectionShowData](t, resp)
}

func TestConnectionShowOneConnection(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	d := showOf(t, h, "4")
	if d.Connection == nil || d.Connection.ID != 4 || d.Connection.Host != "api.example.com" || d.Accounts != api.AccountsAll {
		t.Fatalf("connection %+v", d.Connection)
	}
	p := d.Program
	if p.Program != "/usr/bin/curl" || p.Proof != "proven" || p.Name != "/usr/bin/curl" || p.Connections != 2 ||
		p.FirstSeenAt != "2026-12-01T09:00:00Z" || p.LastSeenAt != "2026-12-01T09:03:00Z" || p.ServerCount != 2 ||
		len(p.Servers) != 2 || len(p.Hashes) != 1 || p.Hashes[0] != (api.HashData{Count: 2}) || p.Newest == nil || p.Newest.ID != 4 {
		t.Fatalf("program %+v", p)
	}
}

func TestConnectionShowAnUnknownProgramSaysWhy(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	p := showOf(t, h, "5").Program
	if p.Proof != "unknown" || p.Reason != "exec_since_connect" || p.Name != "bash" {
		t.Fatalf("program %+v", p)
	}
	p = showOf(t, h, "unknown, ran exec since it connected (bash)").Program
	if p.Connections != 1 || p.Reason != "exec_since_connect" {
		t.Fatalf("by its text: %+v", p)
	}
}

// Another account's connection answers as one that is not there: the
// answer tells nothing of other accounts.
func TestConnectionShowOfAnotherAccountIsNotFound(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000) }), nil)
	other := h.mustCall(showReq("2"))
	missing := h.mustCall(showReq("99"))
	wantCode(t, other, out.ConnectionNotFound)
	wantCode(t, missing, out.ConnectionNotFound)
	if strings.Replace(other.Error.Message, "2", "99", 1) != missing.Error.Message || other.Error.Hint != missing.Error.Hint {
		t.Fatalf("the answers differ: %+v %+v", other.Error, missing.Error)
	}
	resp := h.mustCall(showReq("wget"))
	wantCode(t, resp, out.ConnectionNotFound)
	// A program started through a link is recorded under the file it runs;
	// the hint says how to find it by the name a person types.
	if !strings.Contains(resp.Error.Hint, "listed under the file it runs") || !strings.Contains(resp.Error.Hint, "--find") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	if d := showOf(t, h, "1"); d.Accounts != api.AccountsOwn || d.Program.Accounts != 1 {
		t.Fatalf("its own: %+v", d)
	}
}

func TestConnectionShowAProgramByName(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	d := showOf(t, h, "wget")
	if d.Connection != nil || d.Program.Program != "/usr/bin/wget" || d.Program.Connections != 1 {
		t.Fatalf("%+v", d)
	}
	resp := h.mustCall(showReq("curl"))
	wantCode(t, resp, out.ProgramInvalid)
	if !strings.Contains(resp.Error.Hint, `"/usr/bin/curl", "/usr/local/bin/curl"`) || resp.Error.Message != `2 programs are named "curl"` {
		t.Fatalf("the answer does not list the programs: %+v", resp.Error)
	}
	if d := showOf(t, h, "/usr/local/bin/curl"); d.Program.Connections != 1 {
		t.Fatalf("by path: %+v", d)
	}
	resp = h.mustCall(showReq("nothing\x1b[2J"))
	wantCode(t, resp, out.ConnectionNotFound)
	if strings.ContainsRune(resp.Error.Message, '\x1b') {
		t.Fatalf("the message holds the raw escape: %q", resp.Error.Message)
	}
}

func TestConnectionShowManyProgramsOfOneName(t *testing.T) {
	f := newFx(t, fxOpts{})
	var cs []store.Connection
	for i := range maxChoices + 3 {
		cs = append(cs, connOf(i, "1", fmt.Sprintf("/opt/v%02d/python3", i), "", "192.0.2.1", 1))
	}
	logged(t, f, cs...)
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(showReq("python3"))
	wantCode(t, resp, out.ProgramInvalid)
	if strings.Count(resp.Error.Hint, "/python3") != maxChoices || !strings.HasSuffix(resp.Error.Hint, ", and more") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	if resp.Error.Message != `more than 10 programs are named "python3"` {
		t.Fatalf("message %q", resp.Error.Message)
	}
}

func TestConnectionShowRefusesBadArguments(t *testing.T) {
	f := sampleLog(t, "")
	h := start(t, f.config(nil), nil)
	for name, args := range map[string]string{
		"no name":          `{}`,
		"an empty name":    `{"name":""}`,
		"a long name":      `{"name":"` + strings.Repeat("a", store.MaxPath+1) + `"}`,
		"an unknown field": `{"name":"1","all":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, h.mustCall(withArgs("connection show", false, args)), out.CodeUsage)
		})
	}
	// A number that is no id is a program's name.
	for _, name := range []string{"0", "007x", "99999999999999999999"} {
		wantCode(t, h.mustCall(showReq(name)), out.ConnectionNotFound)
	}
}

func TestRowID(t *testing.T) {
	for name, want := range map[string]int64{"1": 1, "12": 12, "007": 7, "9223372036854775807": 9223372036854775807} {
		if id, ok := rowID(name); !ok || id != want {
			t.Errorf("%q: %d %v", name, id, ok)
		}
	}
	for _, name := range []string{"", "0", "-1", "+1", "1e3", " 1", "1 ", "9223372036854775808", "١٢"} {
		if _, ok := rowID(name); ok {
			t.Errorf("%q is read as an id", name)
		}
	}
}

// The denied view gives a caller its own account's connections only, as
// every read does.
func TestConnectionListDeniedIsTheCallersOwn(t *testing.T) {
	f := newFx(t, fxOpts{})
	deny := func(c store.Connection) store.Connection {
		c.Verdict, c.DecidedBy = "deny", "mode"
		return c
	}
	other := me() + 1000
	logged(t, f,
		deny(connOf(0, strconv.FormatUint(uint64(other), 10), "/usr/bin/curl", "a.example", "192.0.2.1", 443)), // 1
		deny(connOf(1, "0", "/usr/bin/wget", "b.example", "192.0.2.2", 443)),                                   // 2
		connOf(2, "0", "/usr/bin/wget", "c.example", "192.0.2.3", 443),                                         // 3: allowed
	)
	args := api.ConnectionListArgs{Denied: true, Group: store.GroupProgramServer}
	d := listOf(t, start(t, f.config(nil), nil), args)
	if len(d.Groups) != 2 || d.Groups[0].Program != "/usr/bin/curl" || d.Groups[1].Server != "b.example" || d.Groups[1].LastID != 2 {
		t.Fatalf("root sees %+v", d.Groups)
	}
	d = listOf(t, start(t, f.config(func(c *Config) { c.PeerOf = asUID(other) }), nil), args)
	if len(d.Groups) != 1 || d.Groups[0].Program != "/usr/bin/curl" || d.Accounts != api.AccountsOwn {
		t.Fatalf("another account sees %+v", d)
	}
}
