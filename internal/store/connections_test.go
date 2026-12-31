//go:build linux || darwin

package store

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/rules"
)

// t0 is the time of the first row of these tests.
var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// row is a connection of account to host:port by path, seen at t0 plus
// minutes.
func row(minutes int, account, path, host, ip string, port uint16) Connection {
	source := "dns"
	if host == "" {
		source = "unknown"
	}
	return Connection{SeenAt: t0.Add(time.Duration(minutes) * time.Minute), Account: account,
		Program: Program{Path: path}, Parents: []string{"/usr/bin/bash", "unknown"}, Direction: "out",
		Host: host, HostSource: source, IP: ip, Port: port, Protocol: "tcp",
		Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
}

// observe writes cs in order and waits until they are on disk.
func observe(t *testing.T, s *Store, cs ...Connection) {
	t.Helper()
	before := s.Stats().Written
	for _, c := range cs {
		s.Observe(c)
	}
	waitWritten(t, s, before+uint64(len(cs)))
	if st := s.Stats(); st.Written != before+uint64(len(cs)) {
		t.Fatalf("stats %+v, want %d written", st, before+uint64(len(cs)))
	}
}

// sample is a small log: two accounts, five programs, names and none.
func sample(t *testing.T) *Store {
	t.Helper()
	s := open(t, options(t))
	observe(t, s,
		row(0, "1000", "/usr/bin/curl", "example.com", "93.184.216.34", 443),                // 1
		row(1, "1000", "/usr/bin/curl", "www.example.com", "93.184.216.35", 443),            // 2
		row(2, "1001", "/usr/bin/wget", "example.org", "93.184.216.40", 80),                 // 3
		row(3, "1000", "/opt/my app/bin/sync", "", "192.0.2.7", 8443),                       // 4
		row(4, "0", "/usr/libexec/zoyya/zoyyad", "", "127.0.0.53", 53),                      // 5
		row(5, "1000", "unknown, no exec record (curl)", "notexample.com", "10.0.0.1", 443), // 6
		row(6, "1000", "/usr/local/bin/curl", "ample.com", "198.51.100.1", 443),             // 7
	)
	return s
}

func ids(rows []ConnectionRow) []int64 {
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

func list(t *testing.T, s *Store, q ConnectionQuery) ConnectionPage {
	t.Helper()
	p, err := s.Connections(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnectionsOfAnEmptyLog(t *testing.T) {
	s := open(t, options(t))
	p := list(t, s, ConnectionQuery{})
	if len(p.Rows) != 0 || p.Last != 0 || p.More {
		t.Fatalf("page %+v", p)
	}
	p = list(t, s, ConnectionQuery{Follow: true})
	if len(p.Rows) != 0 || p.Last != 0 || p.More {
		t.Fatalf("a follower of an empty log: %+v", p)
	}
	// The follower of a log that was empty goes on from 0, and gets the
	// rows the oldest first.
	observe(t, s, row(0, "1", "/usr/bin/a", "", "192.0.2.1", 1), row(1, "1", "/usr/bin/b", "", "192.0.2.1", 1))
	p = list(t, s, ConnectionQuery{Follow: true, After: p.Last})
	if got := ids(p.Rows); !slices.Equal(got, []int64{1, 2}) || p.Last != 2 {
		t.Fatalf("the follower after the first rows: %v last=%d", got, p.Last)
	}
}

// The newest rows come first; Before goes on below a page, After above, the
// oldest first; More says a row past the limit matches too.
func TestConnectionsPageByID(t *testing.T) {
	s := sample(t)
	p := list(t, s, ConnectionQuery{Limit: 3})
	if got := ids(p.Rows); !slices.Equal(got, []int64{7, 6, 5}) || !p.More || p.Last != 7 {
		t.Fatalf("newest 3: %v more=%v last=%d", got, p.More, p.Last)
	}
	p = list(t, s, ConnectionQuery{Limit: 3, Before: 5})
	if got := ids(p.Rows); !slices.Equal(got, []int64{4, 3, 2}) || !p.More {
		t.Fatalf("before 5: %v more=%v", got, p.More)
	}
	p = list(t, s, ConnectionQuery{Limit: 3, Before: 2})
	if got := ids(p.Rows); !slices.Equal(got, []int64{1}) || p.More {
		t.Fatalf("before 2: %v more=%v", got, p.More)
	}
	p = list(t, s, ConnectionQuery{Limit: 2, Follow: true, After: 4})
	if got := ids(p.Rows); !slices.Equal(got, []int64{5, 6}) || !p.More {
		t.Fatalf("after 4: %v more=%v", got, p.More)
	}
	p = list(t, s, ConnectionQuery{Follow: true, After: 7})
	if len(p.Rows) != 0 || p.More || p.Last != 7 {
		t.Fatalf("after the last: %+v", p)
	}
	p = list(t, s, ConnectionQuery{Limit: 7})
	if p.More {
		t.Fatal("a limit of exactly the rows says more")
	}
}

// A follower's place past the highest id means the log was emptied and ids
// began again: every row now is new to it.
func TestConnectionsAfterAnEmptiedLog(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, row(0, "1", "/usr/bin/a", "", "192.0.2.1", 1), row(1, "1", "/usr/bin/b", "", "192.0.2.1", 1))
	do(t, raw(t, s.dir), "DELETE FROM connections")
	observe(t, s, row(2, "1", "/usr/bin/c", "", "192.0.2.1", 1))
	p := list(t, s, ConnectionQuery{Follow: true, After: 2})
	if len(p.Rows) != 1 || p.Rows[0].Program != "/usr/bin/c" || p.Last != 1 {
		t.Fatalf("page %+v", p)
	}
}

func TestConnectionsFilter(t *testing.T) {
	s := sample(t)
	tests := []struct {
		name string
		q    ConnectionQuery
		want []int64
	}{
		{"one account", ConnectionQuery{Account: "1001"}, []int64{3}},
		{"since, inclusive", ConnectionQuery{Since: t0.Add(5 * time.Minute)}, []int64{7, 6}},
		{"until, exclusive", ConnectionQuery{Until: t0.Add(2 * time.Minute)}, []int64{2, 1}},
		{"since and until", ConnectionQuery{Since: t0.Add(time.Minute), Until: t0.Add(3 * time.Minute)}, []int64{3, 2}},
		{"since in another zone", ConnectionQuery{Since: t0.Add(6 * time.Minute).In(time.FixedZone("WIB", 7*3600))}, []int64{7}},
		{"direction out", ConnectionQuery{Direction: DirectionOut}, []int64{7, 6, 5, 4, 3, 2, 1}},
		{"direction in", ConnectionQuery{Direction: DirectionIn}, []int64{}},
		{"find in the program, any case", ConnectionQuery{Find: "WGET"}, []int64{3}},
		{"find in the host", ConnectionQuery{Find: "example.org"}, []int64{3}},
		{"find in the address", ConnectionQuery{Find: "192.0.2"}, []int64{4}},
		{"find a space", ConnectionQuery{Find: "my app"}, []int64{4}},
		{"find takes % literally", ConnectionQuery{Find: "%"}, []int64{}},
		{"find takes _ literally", ConnectionQuery{Find: "_"}, []int64{}},
		{"focus on a path", ConnectionQuery{Focus: "/usr/bin/curl"}, []int64{2, 1}},
		{"focus on a program's name", ConnectionQuery{Focus: "curl"}, []int64{7, 2, 1}},
		{"focus on a part of a name is no match", ConnectionQuery{Focus: "url"}, []int64{}},
		{"focus on a host", ConnectionQuery{Focus: "www.example.com"}, []int64{2}},
		{"focus on a host in another case", ConnectionQuery{Focus: "WWW.Example.COM"}, []int64{2}},
		{"focus on a path is in its case", ConnectionQuery{Focus: "/USR/BIN/CURL"}, []int64{}},
		{"focus on a domain", ConnectionQuery{Focus: "example.com"}, []int64{2, 1}},
		{"focus on a part of a domain is no match", ConnectionQuery{Focus: "ample.com"}, []int64{7}},
		{"focus on an address", ConnectionQuery{Focus: "127.0.0.53"}, []int64{5}},
		{"focus on a part of an address is no match", ConnectionQuery{Focus: "127.0.0"}, []int64{}},
		{"hide a program", ConnectionQuery{Hide: "/usr/libexec/zoyya/zoyyad"}, []int64{7, 6, 4, 3, 2, 1}},
		{"all at once", ConnectionQuery{Account: "1000", Find: "example", Focus: "curl", Since: t0.Add(time.Minute)}, []int64{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ids(list(t, s, tt.q).Rows); !slices.Equal(got, tt.want) {
				t.Fatalf("ids %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConnectionsReturnsEveryField(t *testing.T) {
	s := open(t, options(t))
	c := row(0, "1000", "/usr/bin/curl", "example.com", "93.184.216.34", 443)
	c.Program.SHA256 = strings.Repeat("ab", 32)
	c.Protocol = "udp"
	observe(t, s, c)
	p := list(t, s, ConnectionQuery{})
	want := ConnectionRow{ID: 1, SeenAt: "2026-12-01T09:00:00Z", Account: "1000", Program: "/usr/bin/curl",
		SHA256: strings.Repeat("ab", 32), Parents: []string{"/usr/bin/bash", "unknown"}, Direction: "out",
		Host: "example.com", HostSource: "dns", IP: "93.184.216.34", Port: 443, Protocol: "udp",
		Verdict: "allow", DecidedBy: "mode", Mode: "silent-allow"}
	if len(p.Rows) != 1 || fmt.Sprint(p.Rows[0]) != fmt.Sprint(want) {
		t.Fatalf("row %+v\nwant %+v", p.Rows, want)
	}
}

// A row a rule denied names that rule when it is read back.
func TestConnectionsNameTheRuleThatDecided(t *testing.T) {
	s := open(t, options(t))
	c := row(0, "1000", "/usr/bin/curl", "example.com", "93.184.216.34", 443)
	c.Verdict, c.DecidedBy, c.RuleOrigin, c.RuleNumber = "deny", "rule", "local", 3
	observe(t, s, c, row(1, "1000", "/usr/bin/curl", "example.com", "93.184.216.34", 443))
	p := list(t, s, ConnectionQuery{})
	if len(p.Rows) != 2 || p.Rows[1].RuleNumber != 3 || p.Rows[1].RuleOrigin != "local" || p.Rows[0].RuleNumber != 0 {
		t.Fatalf("rows %+v", p.Rows)
	}
}

// A program path or host with line breaks, control characters and
// characters that reorder text comes back escaped, and the escaped text,
// as the output shows it, finds the row.
func TestConnectionsHostileTextComesBackEscaped(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, row(0, "1000", "/tmp/evil\n\x1b[31mred\u202e", "bad\x07host.example", "192.0.2.1", 1))
	r := list(t, s, ConnectionQuery{}).Rows[0]
	if r.Program != `/tmp/evil\n\x1b[31mred\u202e` || r.Host != `bad\x07host.example` {
		t.Fatalf("program %q host %q", r.Program, r.Host)
	}
	if got := ids(list(t, s, ConnectionQuery{Focus: `/tmp/evil\n\x1b[31mred\u202e`}).Rows); !slices.Equal(got, []int64{1}) {
		t.Fatalf("focus on the escaped text: %v", got)
	}
}

// Parents someone edited into something that is not a list show as none.
func TestConnectionsParentsThatAreNotAListShowAsNone(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, row(0, "1", "/usr/bin/a", "", "192.0.2.1", 1))
	do(t, raw(t, s.dir), `UPDATE connections SET parents = '{"x":1}'`)
	if r := list(t, s, ConnectionQuery{}).Rows[0]; r.Parents == nil || len(r.Parents) != 0 {
		t.Fatalf("parents %#v", r.Parents)
	}
}

func TestConnectionQueryIsChecked(t *testing.T) {
	s := open(t, options(t))
	long := strings.Repeat("a", MaxPath+1)
	for name, q := range map[string]ConnectionQuery{
		"limit over the page":  {Limit: MaxConnectionPage + 1},
		"negative limit":       {Limit: -1},
		"negative before":      {Before: -1},
		"follow below before":  {Follow: true, Before: 3},
		"after without follow": {After: 1},
		"unknown direction":    {Direction: "any"},
		"long find":            {Find: long},
		"long focus":           {Focus: long},
		"long hide":            {Hide: long},
	} {
		if _, err := s.Connections(context.Background(), q); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := s.ConnectionGroups(context.Background(), ConnectionQuery{}, "country", 0); err == nil {
		t.Error("an unknown grouping: no error")
	}
	if _, err := s.ProgramsNamed(context.Background(), long, "", 10); err == nil {
		t.Error("a long program name: no error")
	}
}

func groupsOf(t *testing.T, s *Store, q ConnectionQuery, by string, offset int) GroupPage {
	t.Helper()
	p, err := s.ConnectionGroups(context.Background(), q, by, offset)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnectionGroups(t *testing.T) {
	s := sample(t)
	observe(t, s, row(7, "1000", "/usr/bin/curl", "WWW.Example.COM", "93.184.216.34", 443)) // 8
	g := groupsOf(t, s, ConnectionQuery{Account: "1000"}, GroupProgram, 0)
	want := []ConnectionGroup{
		{Key: "/usr/bin/curl", Count: 3, First: "2026-12-01T09:00:00Z", Last: "2026-12-01T09:07:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "/opt/my app/bin/sync", Count: 1, First: "2026-12-01T09:03:00Z", Last: "2026-12-01T09:03:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "/usr/local/bin/curl", Count: 1, First: "2026-12-01T09:06:00Z", Last: "2026-12-01T09:06:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "unknown, no exec record (curl)", Count: 1, First: "2026-12-01T09:05:00Z", Last: "2026-12-01T09:05:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
	}
	if fmt.Sprint(g.Groups) != fmt.Sprint(want) || g.More {
		t.Fatalf("by program\n%+v\nwant\n%+v", g, want)
	}
	g = groupsOf(t, s, ConnectionQuery{Focus: "curl"}, GroupServer, 0)
	want = []ConnectionGroup{
		{Key: "www.example.com", Count: 2, First: "2026-12-01T09:01:00Z", Last: "2026-12-01T09:07:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "ample.com", Count: 1, First: "2026-12-01T09:06:00Z", Last: "2026-12-01T09:06:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "example.com", Count: 1, First: "2026-12-01T09:00:00Z", Last: "2026-12-01T09:00:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
	}
	if fmt.Sprint(g.Groups) != fmt.Sprint(want) {
		t.Fatalf("by server\n%+v\nwant\n%+v", g, want)
	}
	// By domain: www.example.com in either case and example.com are one
	// domain; notexample.com and ample.com are their own; a row with no
	// host counts under its address.
	g = groupsOf(t, s, ConnectionQuery{}, GroupDomain, 0)
	keys := []string{}
	for _, x := range g.Groups {
		keys = append(keys, fmt.Sprintf("%s=%d", x.Key, x.Count))
	}
	if g.Groups[0].First != "2026-12-01T09:00:00Z" || g.Groups[0].Last != "2026-12-01T09:07:00Z" {
		t.Fatalf("the times of example.com: %+v", g.Groups[0])
	}
	if got := strings.Join(keys, " "); got != "example.com=3 127.0.0.53=1 192.0.2.7=1 ample.com=1 example.org=1 notexample.com=1" {
		t.Fatalf("by domain: %s", got)
	}
	if g := groupsOf(t, s, ConnectionQuery{Focus: "sync"}, GroupServer, 0); len(g.Groups) != 1 || g.Groups[0].Key != "192.0.2.7" {
		t.Fatalf("a server with no name: %+v", g)
	}
	if g := groupsOf(t, s, ConnectionQuery{Account: "nobody"}, GroupServer, 0); len(g.Groups) != 0 || g.More {
		t.Fatalf("no rows: %+v", g)
	}
}

// A group carries the verdict of its last row and what gave it: the row
// seen last, the higher id on a tie, a fold's last repeat counting as its
// row's time.
func TestConnectionGroupsLastVerdict(t *testing.T) {
	s := sample(t)
	// Two rows at the same time: the higher id wins. The higher id holds the
	// verdict that sorts first as text, so a text order cannot pass for it.
	held := row(8, "1000", "/usr/bin/curl", "example.com", "93.184.216.34", 443)
	held.Verdict, held.DecidedBy = "held", "fail"
	denied := row(8, "1000", "/usr/bin/curl", "example.com", "93.184.216.36", 443)
	denied.Verdict, denied.DecidedBy, denied.RuleOrigin, denied.RuleNumber = "deny", "rule", "local", 1
	observe(t, s, held, denied)
	want := map[string]string{
		"/usr/bin/curl":        "deny rule",
		"/usr/bin/wget":        "allow mode",
		"/opt/my app/bin/sync": "allow mode",
	}
	for _, g := range groupsOf(t, s, ConnectionQuery{}, GroupProgram, 0).Groups {
		if w, ok := want[g.Key]; ok && g.LastVerdict+" "+g.LastDecidedBy != w {
			t.Errorf("%s: last %q %q, want %s", g.Key, g.LastVerdict, g.LastDecidedBy, w)
		}
	}
	c, err := s.ConnectionCountries(context.Background(), ConnectionQuery{Focus: "curl"}, fakeCountry, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range c.Groups {
		if g.LastVerdict == "" || g.LastDecidedBy == "" {
			t.Errorf("country %s: no last verdict: %+v", g.Key, g)
		}
	}
}

// Groups come a page at a time after an offset, and the page says when more
// groups match.
func TestConnectionGroupsPage(t *testing.T) {
	s := sample(t)
	var keys []string
	offset := 0
	for {
		g := groupsOf(t, s, ConnectionQuery{Limit: 2}, GroupDomain, offset)
		for _, x := range g.Groups {
			keys = append(keys, x.Key)
		}
		offset += len(g.Groups)
		if !g.More {
			break
		}
		if len(g.Groups) != 2 {
			t.Fatalf("a page that says more holds %d", len(g.Groups))
		}
	}
	if got := strings.Join(keys, " "); got != "example.com 127.0.0.53 192.0.2.7 ample.com example.org notexample.com" {
		t.Fatalf("pages: %s", got)
	}
	if _, err := s.ConnectionGroups(context.Background(), ConnectionQuery{}, GroupDomain, -1); err == nil {
		t.Fatal("a negative offset: no error")
	}
}

func TestConnectionByID(t *testing.T) {
	s := sample(t)
	ctx := context.Background()
	r, ok, err := s.Connection(ctx, 3, "")
	if err != nil || !ok || r.Program != "/usr/bin/wget" {
		t.Fatalf("row 3: %+v %v %v", r, ok, err)
	}
	if _, ok, err := s.Connection(ctx, 3, "1000"); err != nil || ok {
		t.Fatalf("another account's row: %v %v", ok, err)
	}
	if r, ok, err := s.Connection(ctx, 3, "1001"); err != nil || !ok || r.ID != 3 {
		t.Fatalf("its own account's row: %v %v", ok, err)
	}
	if _, ok, err := s.Connection(ctx, 99, ""); err != nil || ok {
		t.Fatalf("no such row: %v %v", ok, err)
	}
}

func TestProgramsNamed(t *testing.T) {
	s := sample(t)
	ctx := context.Background()
	for _, tt := range []struct {
		name, account string
		want          []string
	}{
		{"curl", "", []string{"/usr/bin/curl", "/usr/local/bin/curl"}},
		{"/usr/bin/curl", "", []string{"/usr/bin/curl"}},
		{"wget", "1000", nil},
		{"wget", "1001", []string{"/usr/bin/wget"}},
		{"url", "", nil},
		{"sync", "", []string{"/opt/my app/bin/sync"}},
		{"unknown, no exec record (curl)", "", []string{"unknown, no exec record (curl)"}},
	} {
		got, err := s.ProgramsNamed(ctx, tt.name, tt.account, 10)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%q of %q: %v %v, want %v", tt.name, tt.account, got, err, tt.want)
		}
	}
	if got, _ := s.ProgramsNamed(ctx, "curl", "", 1); len(got) != 1 {
		t.Errorf("max 1: %v", got)
	}
}

func TestProgramStats(t *testing.T) {
	s := sample(t)
	c := row(8, "1001", "/usr/bin/curl", "example.com", "93.184.216.34", 443)
	c.Program.SHA256 = strings.Repeat("cd", 32)
	c.Parents = []string{"/usr/bin/zsh"}
	observe(t, s, c, row(9, "1000", "/usr/bin/curl", "", "192.0.2.9", 22))
	ctx := context.Background()
	st, ok, err := s.ProgramStats(ctx, "/usr/bin/curl", "")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if st.Count != 4 || st.First != "2026-12-01T09:00:00Z" || st.Last != "2026-12-01T09:09:00Z" || st.Accounts != 2 || st.Servers != 3 {
		t.Fatalf("counts %+v", st)
	}
	wantTop := []ServerCount{
		{Host: "example.com", Port: 443, Protocol: "tcp", Count: 2, Last: "2026-12-01T09:08:00Z"},
		{IP: "192.0.2.9", Port: 22, Protocol: "tcp", Count: 1, Last: "2026-12-01T09:09:00Z"},
		{Host: "www.example.com", Port: 443, Protocol: "tcp", Count: 1, Last: "2026-12-01T09:01:00Z"},
	}
	if fmt.Sprint(st.Top) != fmt.Sprint(wantTop) {
		t.Fatalf("top %+v", st.Top)
	}
	if want := []HashCount{{"", 3}, {strings.Repeat("cd", 32), 1}}; fmt.Sprint(st.Hashes) != fmt.Sprint(want) {
		t.Fatalf("hashes %+v", st.Hashes)
	}
	if st.Newest.ID != 9 || st.Newest.IP != "192.0.2.9" {
		t.Fatalf("newest %+v", st.Newest)
	}
	st, ok, err = s.ProgramStats(ctx, "/usr/bin/curl", "1001")
	if err != nil || !ok || st.Count != 1 || st.Accounts != 1 || st.Newest.Parents[0] != "/usr/bin/zsh" {
		t.Fatalf("one account: %+v %v %v", st, ok, err)
	}
	if _, ok, err := s.ProgramStats(ctx, "/usr/bin/none", ""); err != nil || ok {
		t.Fatalf("no rows: %v %v", ok, err)
	}
}

// Many servers: only the MaxServers with the most rows are listed, and
// Servers counts them all.
func TestProgramStatsListsTheTopServers(t *testing.T) {
	s := open(t, options(t))
	var cs []Connection
	for i := range MaxServers + 5 {
		for range i + 1 {
			cs = append(cs, row(i, "1", "/usr/bin/a", fmt.Sprintf("h%02d.example", i), "192.0.2.1", 443))
		}
	}
	observe(t, s, cs...)
	st, _, err := s.ProgramStats(context.Background(), "/usr/bin/a", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Top) != MaxServers || st.Servers != MaxServers+5 || st.Top[0].Host != "h24.example" {
		t.Fatalf("top %d servers %d first %+v", len(st.Top), st.Servers, st.Top[0])
	}
}

// Readers and the writer run at once: every read sees whole rows, in id
// order, and a follower going on from Last never sees a row twice or misses
// one.
func TestConnectionsReadWhileTheLogIsWritten(t *testing.T) {
	s := open(t, options(t))
	const n = 2000
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range n {
			s.Observe(row(i, "1", "/usr/bin/a", "", "192.0.2.1", uint16(i%65535)))
		}
	}()
	seen := map[int64]bool{}
	var last int64
	deadline := time.Now().Add(30 * time.Second)
	for len(seen) < n && time.Now().Before(deadline) {
		p, err := s.Connections(context.Background(), ConnectionQuery{Follow: true, After: last})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Rows {
			if seen[r.ID] {
				t.Fatalf("row %d seen twice", r.ID)
			}
			if r.ID <= last {
				t.Fatalf("row %d after %d", r.ID, last)
			}
			seen[r.ID], last = true, r.ID
		}
		if !p.More && p.Last > last {
			last = p.Last
		}
	}
	wg.Wait()
	waitWritten(t, s, n)
	if p := list(t, s, ConnectionQuery{Follow: true, After: last}); len(seen)+len(p.Rows) != n {
		t.Fatalf("seen %d and %d after, want %d", len(seen), len(p.Rows), n)
	}
}

// largeRows is the size of the large log: 100,000 rows, fewer under the
// race detector (race_test.go).
var largeRows = 100000

// The reads of a large log stay fast: a page, a search, a focus, a grouping
// and the counts of a program over 100,000 rows, each well inside the 10
// seconds zoyyad gives a request.
func TestConnectionsOfALargeLog(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a large log")
	}
	s := open(t, options(t))
	db := raw(t, s.dir)
	do(t, db, `INSERT INTO programs (id, path, first_seen_at) VALUES (1, '/usr/bin/curl', '2026-12-01T09:00:00Z'),
		(2, '/usr/bin/wget', '2026-12-01T09:00:00Z')`)
	do(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO connections (seen_at, last_seen_at, account, program_id, parents, direction, host, host_source,
			ip, port, protocol, verdict, decided_by, mode)
		SELECT strftime('%Y-%m-%dT%H:%M:%SZ', '2026-12-01T09:00:00Z', '+' || i || ' seconds'),
			strftime('%Y-%m-%dT%H:%M:%SZ', '2026-12-01T09:00:00Z', '+' || i || ' seconds'),
			CAST(1000 + i % 3 AS TEXT), 1 + i % 2, '["/usr/bin/bash"]', 'out', 'h' || (i % 5000) || '.example',
			'dns', '192.0.2.' || (i % 250), 443, 'tcp', 'allow', 'mode', 'silent-allow' FROM n`, largeRows)
	ctx := context.Background()
	for name, f := range map[string]func() (int, error){
		"newest page": func() (int, error) {
			p, err := s.Connections(ctx, ConnectionQuery{Account: "1001"})
			return len(p.Rows), err
		},
		"find": func() (int, error) {
			p, err := s.Connections(ctx, ConnectionQuery{Find: "h1999.example"})
			return len(p.Rows), err
		},
		"focus": func() (int, error) {
			p, err := s.Connections(ctx, ConnectionQuery{Focus: "wget", Since: t0.Add(1000 * time.Second)})
			return len(p.Rows), err
		},
		"group by server": func() (int, error) {
			g, err := s.ConnectionGroups(ctx, ConnectionQuery{}, GroupServer, 0)
			return len(g.Groups), err
		},
		"group by domain": func() (int, error) {
			g, err := s.ConnectionGroups(ctx, ConnectionQuery{}, GroupDomain, 0)
			return len(g.Groups), err
		},
		"program stats": func() (int, error) {
			st, _, err := s.ProgramStats(ctx, "/usr/bin/curl", "")
			return int(st.Count), err
		},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		n, err := f()
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		t.Logf("%s over %d rows: %d in %v, %d MiB allocated", name, largeRows, n, took,
			(after.TotalAlloc-before.TotalAlloc)>>20)
		if err != nil || n == 0 {
			t.Fatalf("%s: %d %v", name, n, err)
		}
		// Measured: at most 0.8 s for 100,000 rows without the race detector.
		if took > 3*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}

func TestDomainOf(t *testing.T) {
	for host, want := range map[string]string{
		"www.example.com":   "example.com",
		"example.com":       "example.com",
		"a.b.example.co.uk": "example.co.uk",
		"WWW.Example.COM.":  "example.com",
		"localhost":         "localhost",
		"com":               "com",
		"co.uk":             "co.uk",
		"bücher.example.de": "example.de",
		"":                  "",
	} {
		if got := DomainOf(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

// A page of the largest rows the log keeps (a 4 KB path and 8 KB of
// parents, which any account can make with its own program) stops at the
// bytes of a page, not at its count of rows: one read holds a few MiB, not
// the 10,000 rows of a page. Measured before the bound: 292 MiB allocated
// and 127 MiB live for one read.
func TestConnectionsStopAtTheBytesOfAPage(t *testing.T) {
	s := open(t, options(t))
	db := raw(t, s.dir)
	path := "/home/u/" + strings.Repeat("d/", (MaxPath-16)/2) + "x"
	parents := `["` + strings.Repeat("p", 4000) + `","` + strings.Repeat("q", 4000) + `"]`
	do(t, db, `INSERT INTO programs (id, path, first_seen_at) VALUES (1, ?, '2026-12-01T09:00:00Z')`, path)
	do(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
		INSERT INTO connections (seen_at, last_seen_at, account, program_id, parents, direction, host, host_source,
			ip, port, protocol, verdict, decided_by, mode)
		SELECT '2026-12-01T09:00:00Z', '2026-12-01T09:00:00Z', '1000', 1, ?, 'out', '', 'unknown',
			'192.0.2.1', i % 65536, 'tcp', 'allow', 'mode', 'silent-allow' FROM n`, parents)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p, err := s.Connections(context.Background(), ConnectionQuery{Account: "1000"})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, r := range p.Rows {
		size += r.textBytes()
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d rows, %d KiB of text, %d MiB allocated", len(p.Rows), size>>10, alloc>>20)
	if !p.More || len(p.Rows) == 0 || len(p.Rows) >= 1000 {
		t.Fatalf("%d rows, more=%v", len(p.Rows), p.More)
	}
	if size > MaxPageBytes+16<<10 {
		t.Fatalf("%d bytes of text in one page", size)
	}
	if alloc > 64<<20 {
		t.Fatalf("one read allocated %d MiB", alloc>>20)
	}
	// The next page goes on below it, and the pages hold every row once.
	seen := len(p.Rows)
	for p.More {
		if p, err = s.Connections(context.Background(), ConnectionQuery{Before: p.Rows[len(p.Rows)-1].ID}); err != nil {
			t.Fatal(err)
		}
		seen += len(p.Rows)
	}
	if seen != 10000 {
		t.Fatalf("the pages hold %d rows", seen)
	}
}

// A grouping of many groups stops at the bytes of a page too.
func TestConnectionGroupsStopAtTheBytesOfAPage(t *testing.T) {
	s := open(t, options(t))
	db := raw(t, s.dir)
	do(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
		INSERT INTO programs (id, path, first_seen_at)
		SELECT i, '/opt/' || i || '/' || printf('%.4000c', 'x'), '2026-12-01T09:00:00Z' FROM n`)
	do(t, db, `INSERT INTO connections (seen_at, last_seen_at, account, program_id, direction, host_source,
			ip, port, verdict, decided_by)
		SELECT '2026-12-01T09:00:00Z', '2026-12-01T09:00:00Z', '1000', id, 'out', 'unknown', '192.0.2.1', 1,
			'allow', 'mode' FROM programs`)
	g, err := s.ConnectionGroups(context.Background(), ConnectionQuery{}, GroupProgram, 0)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, x := range g.Groups {
		size += len(x.Key)
	}
	if !g.More || len(g.Groups) >= 2000 || size > MaxPageBytes+8<<10 {
		t.Fatalf("%d groups, %d bytes of keys, more=%v", len(g.Groups), size, g.More)
	}
}

// The signed column comes from the signature the rule engine reads: only a
// valid signature is signed, an unknown one or one past the known states is
// not.
func TestProgramSignedFollowsTheSignature(t *testing.T) {
	s := open(t, options(t))
	sigs := []rules.Signature{rules.SignatureUnknown, rules.SignatureNone, rules.SignatureValid, rules.SignatureValid + 1}
	for i, sig := range sigs {
		c := row(i, "1000", fmt.Sprintf("/opt/p%d", i), "example.com", "192.0.2.1", 443)
		c.Program.Signature = sig
		observe(t, s, c)
	}
	db := raw(t, s.dir)
	for i, sig := range sigs {
		var signed bool
		if err := db.QueryRow(`SELECT signed FROM programs WHERE path = ?`, fmt.Sprintf("/opt/p%d", i)).Scan(&signed); err != nil {
			t.Fatal(err)
		}
		if want := sig == rules.SignatureValid; signed != want {
			t.Errorf("signature %d: signed = %v, want %v", sig, signed, want)
		}
	}
}

// A stand-in for the country database: the test says which country each
// address has, so the counts are checked by hand.
func fakeCountry(a netip.Addr) string {
	switch a.String() {
	case "93.184.216.34", "93.184.216.35", "93.184.216.40":
		return "US"
	case "198.51.100.1":
		return "NL"
	}
	return "unknown"
}

func TestConnectionCountries(t *testing.T) {
	s := sample(t)
	observe(t, s, row(7, "1000", "/usr/bin/curl", "WWW.Example.COM", "93.184.216.34", 443)) // 8
	get := func(q ConnectionQuery, offset int) GroupPage {
		t.Helper()
		p, err := s.ConnectionCountries(context.Background(), q, fakeCountry, offset)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	g := get(ConnectionQuery{}, 0)
	want := []ConnectionGroup{
		{Key: "US", Count: 4, First: "2026-12-01T09:00:00Z", Last: "2026-12-01T09:07:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "unknown", Count: 3, First: "2026-12-01T09:03:00Z", Last: "2026-12-01T09:05:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
		{Key: "NL", Count: 1, First: "2026-12-01T09:06:00Z", Last: "2026-12-01T09:06:00Z", LastVerdict: "allow", LastDecidedBy: "mode"},
	}
	if fmt.Sprint(g.Groups) != fmt.Sprint(want) || g.More {
		t.Fatalf("by country\n%+v\nwant\n%+v", g, want)
	}
	// The query chooses the rows: account 1001 has one row, in the US.
	if g := get(ConnectionQuery{Account: "1001"}, 0); len(g.Groups) != 1 || g.Groups[0].Key != "US" || g.Groups[0].Count != 1 {
		t.Fatalf("one account: %+v", g)
	}
	// Pages: two groups, then the last one.
	p := get(ConnectionQuery{Limit: 2}, 0)
	if len(p.Groups) != 2 || !p.More || p.Groups[1].Key != "unknown" {
		t.Fatalf("first page: %+v", p)
	}
	if p := get(ConnectionQuery{Limit: 2}, 2); len(p.Groups) != 1 || p.More || p.Groups[0].Key != "NL" {
		t.Fatalf("second page: %+v", p)
	}
	if _, err := s.ConnectionCountries(context.Background(), ConnectionQuery{}, fakeCountry, -1); err == nil {
		t.Fatal("a negative offset was taken")
	}
}

// Denied keeps the rows held back, whatever decided them, and the grouping
// by program and server counts each pair, with the id of its last row.
func TestConnectionGroupsOfTheDenied(t *testing.T) {
	s := open(t, options(t))
	with := func(c Connection, verdict, by string) Connection {
		c.Verdict, c.DecidedBy = verdict, by
		return c
	}
	observe(t, s,
		with(row(0, "1000", "/usr/bin/curl", "a.example", "192.0.2.1", 443), "deny", "mode"), // 1
		row(1, "1000", "/usr/bin/curl", "a.example", "192.0.2.1", 443),                       // 2: allowed
		with(row(2, "1000", "/usr/bin/curl", "A.example", "192.0.2.1", 443), "deny", "fail"), // 3
		with(row(3, "1000", "/usr/bin/curl", "", "192.0.2.7", 443), "ask", "mode"),           // 4
		with(row(4, "1001", "/opt/my app/x", "a.example", "192.0.2.1", 443), "deny", "mode"), // 5
	)
	if got := ids(list(t, s, ConnectionQuery{Denied: true}).Rows); fmt.Sprint(got) != "[5 4 3 1]" {
		t.Fatalf("denied rows %v", got)
	}
	g := groupsOf(t, s, ConnectionQuery{Denied: true}, GroupProgramServer, 0)
	want := []string{"/usr/bin/curl|a.example|2|3|fail", "/opt/my app/x|a.example|1|5|mode", "/usr/bin/curl|192.0.2.7|1|4|mode"}
	var got []string
	for _, x := range g.Groups {
		if x.Key != x.Program+" "+x.Server {
			t.Errorf("key %q of %q and %q", x.Key, x.Program, x.Server)
		}
		got = append(got, fmt.Sprintf("%s|%s|%d|%d|%s", x.Program, x.Server, x.Count, x.LastID, x.LastDecidedBy))
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("groups %q\nwant %q", got, want)
	}
	if g := groupsOf(t, s, ConnectionQuery{Denied: true, Account: "1001"}, GroupProgramServer, 0); len(g.Groups) != 1 {
		t.Fatalf("account 1001 sees %+v", g.Groups)
	}
}
