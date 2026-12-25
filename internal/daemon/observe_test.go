//go:build linux || darwin

package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

type connRow struct {
	path, account, direction, host, hostSource, ip, protocol, verdict, decidedBy, mode string
	port                                                                               int
}

// connRows reads the connection rows in the order they were written, a
// folded row once per connection it counts. The log must be closed first,
// so its queue is on disk.
func connRows(t *testing.T, dir string) []connRow {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT p.path, c.account, c.direction, c.host, c.host_source, c.ip, c.port,
		c.protocol, c.verdict, c.decided_by, c.mode, c.repeat_count FROM connections c JOIN programs p ON p.id = c.program_id ORDER BY c.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []connRow
	for rows.Next() {
		var r connRow
		var repeats int
		if err := rows.Scan(&r.path, &r.account, &r.direction, &r.host, &r.hostSource, &r.ip, &r.port,
			&r.protocol, &r.verdict, &r.decidedBy, &r.mode, &repeats); err != nil {
			t.Fatal(err)
		}
		for range repeats {
			out = append(out, r)
		}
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
	o := &Observer{Log: st}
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
		{"not on the host: /usr/bin/git", "1001", "out", "", "unknown", "198.51.100.7", "udp", "allow", "mode", "silent-allow", 53},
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

// A row keeps the hash of its program, and none when the sensor has none.
func TestObserverWritesTheProgramsHash(t *testing.T) {
	const sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	st, dir := openLog(t)
	o := &Observer{Log: st}
	o.Observe(sensor.Event{Seen: time.Now(), Comm: "curl", IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6,
		Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven, Hash: sum}})
	o.Observe(sensor.Event{Seen: time.Now(), Comm: "dig", IP: netip.MustParseAddr("192.0.2.53"), Port: 53, Protocol: 17,
		Send: true, Program: sensor.Program{Path: "/usr/bin/dig", Shown: "/usr/bin/dig", Why: sensor.WhyProven}})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got := map[string]string{}
	rows, err := db.Query(`SELECT path, sha256 FROM programs`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var path, hash string
		if err := rows.Scan(&path, &hash); err != nil {
			t.Fatal(err)
		}
		got[path] = hash
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["/usr/bin/curl"] != sum || got["/usr/bin/dig"] != "" {
		t.Fatalf("programs %v; want curl with its hash, dig with none", got)
	}
}

// A row names the parents of its program, the nearest first, each proven or
// marked unknown, and a chain that is not whole ends in "unknown".
func TestObserverWritesTheParents(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st}
	git := sensor.Parent{Program: sensor.Program{Path: "/usr/bin/git", Shown: "/usr/bin/git", Why: sensor.WhyProven}, Comm: "git"}
	fake := sensor.Parent{Program: sensor.Program{Shown: "/usr/bin/git", Why: sensor.WhyNotOnHost}, Comm: "git"}
	initp := sensor.Parent{Program: sensor.Program{Path: "/sbin/init", Shown: "/sbin/init", Why: sensor.WhyProven}, Comm: "init"}
	for _, ev := range []sensor.Event{
		{Parents: []sensor.Parent{git, initp}, ParentsKnown: true},
		{Parents: []sensor.Parent{fake}, ParentsKnown: false},
		{},
	} {
		ev.Seen, ev.Comm, ev.IP, ev.Port, ev.Protocol = time.Now(), "curl", netip.MustParseAddr("192.0.2.1"), 443, 6
		o.Observe(ev)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT parents FROM connections ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		got = append(got, p)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{`["/usr/bin/git","/sbin/init"]`, `["not on the host: /usr/bin/git","unknown"]`, `["unknown"]`}
	if len(got) != len(want) {
		t.Fatalf("rows %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d parents %s, want %s", i, got[i], want[i])
		}
	}
}

// With no log, an observed connect is dropped without a fault.
func TestObserverWithoutALogDropsTheRow(t *testing.T) {
	(&Observer{}).Observe(sensor.Event{Comm: "curl"})
}

// silentResolver never answers: each lookup waits for its context.
type silentResolver struct{ asked atomic.Int64 }

func (r *silentResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	r.asked.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// tableResolver answers from its table at once.
type tableResolver map[string][]netip.Addr

func (r tableResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r[host], nil
}

func rulesFrom(t *testing.T, src string) func() (*rules.Matcher, rules.Query) {
	t.Helper()
	set, err := rules.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	m, err := rules.NewMatcher(set)
	if err != nil {
		t.Fatal(err)
	}
	return func() (*rules.Matcher, rules.Query) { return m, rules.Query{Now: time.Now()} }
}

// named is a connect of curl to 192.0.2.10 with the names given.
func named(pid uint32, ns ...sensor.Name) sensor.Event {
	return sensor.Event{Seen: time.Now(), UID: 1000, Comm: "curl", Process: sensor.ProcessKey{PID: pid, Start: 1},
		Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
		IP:      netip.MustParseAddr("192.0.2.10"), Port: 443, Protocol: 6, Names: ns}
}

// waitWritten waits until the log wrote n rows.
func waitWritten(t *testing.T, st *store.Store, n uint64, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for st.Stats().Written < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d rows written after %v, want %d", st.Stats().Written, within, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// runObserver runs o until the test ends, and returns the function that
// stops it and waits for its end.
func runObserver(t *testing.T, o *Observer) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		o.Run(ctx)
	}()
	stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return stop
}

const allowAllowed = "[[rule]]\nhost = \"allowed.example\"\naction = \"allow\"\n"

// A name from DNS answers is shown as not confirmed until zoyyad confirms
// it; without lookups it stays so.
func TestObserverShowsANameAsNotConfirmed(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st}
	o.Observe(named(1, sensor.Name{Host: "allowed.example", Own: true, TTL: 60}))
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	if len(got) != 1 || got[0].host != "allowed.example" || got[0].hostSource != "unconfirmed" {
		t.Fatalf("rows %+v", got)
	}
}

// When an allow rule would match through a name that is not confirmed,
// the name is looked up; the row waits for the lookup and then shows the
// name as confirmed (dns), and a later connect finds it confirmed at once.
func TestObserverConfirmsANameAnAllowRuleNeeds(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st, Rules: rulesFrom(t, allowAllowed),
		Lookups: names.NewPool(tableResolver{"allowed.example.": {netip.MustParseAddr("192.0.2.10")}})}
	stop := runObserver(t, o)
	waitRun(t, o)
	name := sensor.Name{Host: "allowed.example", Own: true, TTL: 60}
	o.Observe(named(1, name))
	waitWritten(t, st, 1, 5*time.Second)
	o.Observe(named(1, name))
	waitWritten(t, st, 2, 5*time.Second)
	stop()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	if len(got) != 2 || got[0].hostSource != "dns" || got[1].hostSource != "dns" || got[0].host != "allowed.example" {
		t.Fatalf("rows %+v", got)
	}
	if c := o.Lookups.Counts(); c.Started != 1 || c.Confirmed != 1 {
		t.Fatalf("lookups %+v", c)
	}
}

// pendingRows is how many rows wait for a lookup.
func pendingRows(o *Observer) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, p := range o.pending {
		if !p.done {
			n++
		}
	}
	return n
}

// waitRun waits until Run took the observer, so lookups may start.
func waitRun(t *testing.T, o *Observer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		o.mu.Lock()
		running := o.ctx != nil
		o.mu.Unlock()
		if running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not start")
		}
		time.Sleep(time.Millisecond)
	}
}

// With a resolver that never answers, the rows that need no lookup are
// written at once while a row waits; the waiting row is written after
// names.LookupTime with its name not confirmed; within the 5 seconds a
// timeout is kept, the same name is not looked up again and its rows are
// written at once; and nothing is left running after the stop.
func TestObserverGoesOnWhileTheResolverIsSilent(t *testing.T) {
	before := runtime.NumGoroutine()
	st, dir := openLog(t)
	r := &silentResolver{}
	o := &Observer{Log: st, Rules: rulesFrom(t, allowAllowed), Lookups: names.NewPool(r)}
	stop := runObserver(t, o)
	waitRun(t, o)
	start := time.Now()
	name := sensor.Name{Host: "allowed.example", Own: true, TTL: 60}
	o.Observe(named(1, name))
	for i := range 100 {
		o.Observe(named(uint32(100 + i)))
	}
	if took := time.Since(start); took >= names.LookupTime/2 || pendingRows(o) != 1 {
		t.Fatalf("the rows that need no lookup took %v, %d rows wait; want them queued at once, one waiting", took, pendingRows(o))
	}
	for pendingRows(o) != 0 {
		if time.Since(start) > 5*time.Second {
			t.Fatal("the waiting row was never written")
		}
		time.Sleep(time.Millisecond)
	}
	if took := time.Since(start); took < names.LookupTime {
		t.Fatalf("the waiting row was written after %v, before its lookup's time", took)
	}
	// The row's deadline and the lookup's are the same instant, so the row
	// may be written before Run applies the timed-out result; until then a
	// new row joins the lookup that still runs. Wait for the result.
	for o.Lookups.Counts().Errors != 1 {
		if time.Since(start) > 5*time.Second {
			t.Fatal("the timed-out lookup was never applied")
		}
		time.Sleep(time.Millisecond)
	}
	o.Observe(named(1, name))
	if n := pendingRows(o); n != 0 {
		t.Fatalf("%d rows wait for a pair whose timeout is kept", n)
	}
	if n := r.asked.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1: a timed-out pair is kept 5 s", n)
	}
	stop()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	rows := connRows(t, dir)
	unconfirmed := 0
	for _, row := range rows {
		if row.host == "allowed.example" && row.hostSource == "unconfirmed" {
			unconfirmed++
		}
	}
	if len(rows) != 102 || unconfirmed != 2 {
		t.Fatalf("%d rows, %d with the name not confirmed", len(rows), unconfirmed)
	}
	if c := o.Lookups.Counts(); c.Started != 1 || c.Errors != 1 {
		t.Fatalf("lookups %+v", c)
	}
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after the stop, %d before", runtime.NumGoroutine(), before)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// One process has at most 64 rows waiting; its rows past them are written
// at once, with the name not confirmed. At the stop every waiting row is
// written.
func TestObserverBoundsTheWaitingRows(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st, Rules: rulesFrom(t, allowAllowed), Lookups: names.NewPool(&silentResolver{})}
	stop := runObserver(t, o)
	waitRun(t, o)
	name := sensor.Name{Host: "allowed.example", Own: true, TTL: 60}
	for range maxPendingPerProcess + 6 {
		o.Observe(named(1, name))
	}
	if waiting := pendingRows(o); waiting != maxPendingPerProcess {
		t.Fatalf("%d rows wait, want %d", waiting, maxPendingPerProcess)
	}
	stop()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if rows := connRows(t, dir); len(rows) != maxPendingPerProcess+6 {
		t.Fatalf("%d rows after the stop", len(rows))
	}
}

// doctor's line of the lookups names each count, and is never a fault: a
// name that was not confirmed only means its connection was decided by
// its address.
func TestLookupsCheck(t *testing.T) {
	c := lookupsCheck(names.Counts{Started: 7, Confirmed: 4, Failed: 2, Errors: 1, Full: 3, TooOften: 5})
	if c.Status != api.CheckOK || c.Name != "name lookups" {
		t.Fatalf("%+v", c)
	}
	for _, part := range []string{"7 lookup(s) started", "4 name(s) confirmed", "2 not confirmed because the resolver answered without the address",
		"1 because the lookup timed out", "3 request(s) skipped because 8 lookups ran already", "5 because a process asked more than 4 times"} {
		if !strings.Contains(c.Message, part) {
			t.Errorf("%q lacks %q", c.Message, part)
		}
	}
}

// countingResolver answers from its table at once and counts the lookups.
type countingResolver struct {
	table map[string][]netip.Addr
	asked atomic.Int64
}

func (r *countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked.Add(1)
	return r.table[host], nil
}

// A claim with TTL 0 that the lookup confirms gives a dns row, and the
// next connect within names.MinConfirmedLife finds the name confirmed with
// no second lookup.
func TestObserverConfirmsAClaimWithATTLOfZero(t *testing.T) {
	st, dir := openLog(t)
	r := &countingResolver{table: map[string][]netip.Addr{"allowed.example.": {netip.MustParseAddr("192.0.2.10")}}}
	o := &Observer{Log: st, Rules: rulesFrom(t, allowAllowed), Lookups: names.NewPool(r)}
	stop := runObserver(t, o)
	waitRun(t, o)
	name := sensor.Name{Host: "allowed.example", Own: true, TTL: 0}
	o.Observe(named(1, name))
	waitWritten(t, st, 1, 5*time.Second)
	o.Observe(named(1, name))
	waitWritten(t, st, 2, 5*time.Second)
	stop()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	if len(got) != 2 || got[0].hostSource != "dns" || got[1].hostSource != "dns" {
		t.Fatalf("rows %+v", got)
	}
	if n := r.asked.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
}

// A row shows the verdict the rules would give, with its rule, though the
// sensor holds nothing: a deny by address, and a deny by host when a name
// may be missing. With no rule, the mode allows.
func TestObserverWritesTheDecisionThatWouldApply(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st, Rules: rulesFrom(t, "[[rule]]\nip = \"192.0.2.66\"\naction = \"deny\"\n"+
		"[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n")}
	ev := func(ip string, whole bool) sensor.Event {
		return sensor.Event{Seen: time.Now(), UID: 1000, Comm: "curl", NamesWhole: whole,
			Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
			IP:      netip.MustParseAddr(ip), Port: 443, Protocol: 6}
	}
	o.Observe(ev("192.0.2.66", true))
	o.Observe(ev("192.0.2.1", false))
	o.Observe(ev("192.0.2.1", true))
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	want := []connRow{
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.66", "tcp", "deny", "rule", "silent-allow", 443},
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "deny", "rule", "silent-allow", 443},
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "allow", "mode", "silent-allow", 443},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// A flow the queue dropped is logged as dropped, with what dropped it at
// the moment it decided, even when the row of its connect showed allow:
// here the queue could not prove the program, so a deny rule by program
// stops it (rule 1), while the connect's row, which proved curl, was
// allowed by the mode. A proven program's drop gets its own row too, and a
// drop by the fail action is shown as decided by fail.
func TestObserverLogsTheQueuesDrop(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st, Rules: rulesFrom(t, "[[rule]]\nprogram = \"/usr/bin/wget\"\naction = \"deny\"\n"+
		"[[rule]]\nip = \"192.0.2.66\"\naction = \"deny\"\n")}
	seen := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curl := sensor.Event{Seen: seen, UID: 1000, Comm: "curl", NamesWhole: true,
		Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
		IP:      netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6}
	unknown := sensor.Event{Seen: seen, UID: 1000, NamesWhole: true,
		IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6}
	o.Observe(curl)
	o.Dropped(unknown, o.Decide(unknown), sensor.DropDecided)
	denied := curl
	denied.IP = netip.MustParseAddr("192.0.2.66")
	o.Observe(denied)
	denied.Port = 444 // the queue's own row, not folded into the connect's
	o.Dropped(denied, o.Decide(denied), sensor.DropDecided)
	late := curl
	late.Port = 8443
	o.Dropped(late, sensor.Decision{}, sensor.DropFail)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	want := []connRow{
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "allow", "mode", "silent-allow", 443},
		{"unknown ()", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "deny", "rule", "silent-allow", 443},
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.66", "tcp", "deny", "rule", "silent-allow", 443},
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.66", "tcp", "deny", "rule", "silent-allow", 444},
		{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "deny", "fail", "silent-allow", 8443},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	golden(t, dir, "testdata/queue-drop-rows.json")
}

// golden compares the log's rows as the API gives them, oldest first,
// with the JSON file at path.
func golden(t *testing.T, dir, path string) {
	t.Helper()
	st, err := store.Open(context.Background(), store.Options{Dir: dir, Owner: me()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	page, err := st.Connections(context.Background(), store.ConnectionQuery{Limit: 10, Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.MarshalIndent(page.Rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+"\n" != string(want) {
		t.Errorf("rows:\n%s\nwant:\n%s", got, want)
	}
}

// A drop names the rule as it stood when the queue decided, whatever the
// rules say when the row is written: here the rule set has none now.
func TestObserverLogsTheRuleAsItStoodAtTheDecision(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st}
	o.Dropped(sensor.Event{Seen: time.Now(), UID: 1000, Comm: "curl",
		Program: sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven},
		IP:      netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6},
		sensor.Decision{Verdict: sensor.Drop, By: "rule", RuleVerdict: "deny", RuleOrigin: "local", RuleNumber: 3},
		sensor.DropDecided)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got := connRows(t, dir)
	want := connRow{"/usr/bin/curl", "1000", "out", "", "unknown", "192.0.2.1", "tcp", "deny", "rule", "silent-allow", 443}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("rows %+v, want %+v", got, want)
	}
	var number int
	if err := readOnly(t, dir).QueryRow("SELECT rule_number FROM connections").Scan(&number); err != nil || number != 3 {
		t.Fatalf("rule number %d (%v), want 3", number, err)
	}
}

// A flood of flows dropped as they came is logged as one summary row per
// account and cause: a deny by fail that counts them from the first to the
// last, not one row per packet.
func TestObserverLogsAFloodAsOneSummaryRow(t *testing.T) {
	st, dir := openLog(t)
	o := &Observer{Log: st}
	first := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	o.DroppedMany(sensor.DropSummary{UID: 1000, UIDKnown: true, Cause: sensor.DropOverShare, Count: 100_000,
		First: first, Last: first.Add(9 * time.Second)})
	o.DroppedMany(sensor.DropSummary{Cause: sensor.DropQueueFull, Count: 2, First: first, Last: first})
	o.DroppedMany(sensor.DropSummary{UID: 1000, UIDKnown: true, Cause: sensor.DropQueueFull})
	o.DroppedMany(sensor.DropSummary{UID: 1001, UIDKnown: true, Cause: sensor.DropOverProcess, Count: 5, First: first, Last: first})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	type sum struct {
		path, account, verdict, by, seen, last string
		count                                  int
	}
	rows, err := readOnly(t, dir).Query(`SELECT p.path, c.account, c.verdict, c.decided_by, c.seen_at,
		c.last_seen_at, c.repeat_count FROM connections c JOIN programs p ON p.id = c.program_id ORDER BY c.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []sum
	for rows.Next() {
		var r sum
		if err := rows.Scan(&r.path, &r.account, &r.verdict, &r.by, &r.seen, &r.last, &r.count); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	want := []sum{
		{droppedOverShare, "1000", "deny", "fail", "2026-12-25T10:00:00Z", "2026-12-25T10:00:09Z", 100_000},
		{droppedQueueFull, "", "deny", "fail", "2026-12-25T10:00:00Z", "2026-12-25T10:00:00Z", 2},
		{droppedOverProcess, "1001", "deny", "fail", "2026-12-25T10:00:00Z", "2026-12-25T10:00:00Z", 5},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// readOnly opens the closed log of dir to read it.
func readOnly(t *testing.T, dir string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, store.FileName), RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
