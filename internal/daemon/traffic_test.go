//go:build linux || darwin

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

func trafficReq(args api.TrafficListArgs, agent bool) api.Request {
	b, _ := json.Marshal(args)
	return withArgs("connection traffic list", agent, string(b))
}

func trafficOf(t *testing.T, h *harness, args api.TrafficListArgs) api.TrafficListData {
	t.Helper()
	resp := h.mustCall(trafficReq(args, false))
	checkSnakeKeys(t, resp.Data)
	return decodeData[api.TrafficListData](t, resp)
}

// sampleTraffic is the bytes of two accounts an hour ago, written the way
// the sensor gives them: one socket at a time, two of them curl's.
func sampleTraffic(t *testing.T, settings string) (*fx, time.Time) {
	t.Helper()
	f := newFx(t, fxOpts{settings: settings})
	at := time.Now().Add(-time.Hour)
	curl := sensor.Program{Path: "/usr/bin/curl", Why: sensor.WhyProven}
	o := &Observer{Log: f.log}
	o.Traffic([]sensor.Traffic{
		{At: at, Program: curl, Comm: "curl", UID: 1000, Up: 100, Down: 1000},
		{At: at, Program: curl, Comm: "curl", UID: 1000, Up: 1, Down: 2},
		{At: at, Program: sensor.Program{Why: sensor.WhyGone}, UID: 1001, Up: 5, Down: 5},
	})
	return f, at
}

// The bytes of each socket are summed per account and program, and a
// caller reads only its own account's unless it runs as root, as with
// `connection list`.
func TestConnectionTrafficIsTheCallersOwnUnlessRoot(t *testing.T) {
	f, at := sampleTraffic(t, "")
	since := at.Add(-time.Hour).UTC().Format(time.RFC3339)
	h := start(t, f.config(nil), nil)
	d := trafficOf(t, h, api.TrafficListArgs{Since: since})
	minute := at.UTC().Truncate(time.Minute).Format(time.RFC3339)
	if d.Accounts != api.AccountsAll || d.Unit != store.BucketMinute || len(d.Rows) != 1 ||
		d.Rows[0] != (api.TrafficRow{At: minute, UpBytes: 106, DownBytes: 1007}) {
		t.Fatalf("root: %+v", d)
	}
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000) }), nil)
	d = trafficOf(t, h, api.TrafficListArgs{Since: since, Group: "program"})
	if d.Accounts != api.AccountsOwn || len(d.Rows) != 1 ||
		d.Rows[0] != (api.TrafficRow{Program: "/usr/bin/curl", UpBytes: 101, DownBytes: 1002}) {
		t.Fatalf("1000 per program: %+v", d)
	}
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(4242) }), nil)
	if d = trafficOf(t, h, api.TrafficListArgs{Since: since}); len(d.Rows) != 0 || d.Rows == nil {
		t.Fatalf("an account with no bytes: %+v", d)
	}
}

// agent-read off stops an agent, and a caller that may be one, from
// reading the bytes; an agent reads only its own account's.
func TestConnectionTrafficFollowsAgentRead(t *testing.T) {
	f, _ := sampleTraffic(t, "agent-read = \"off\"\n")
	h := start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000) }), nil)
	wantCode(t, h.mustCall(trafficReq(api.TrafficListArgs{}, true)), out.ServiceDenied)

	f, _ = sampleTraffic(t, "show-other-users = \"on\"\n")
	h = start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000) }), nil)
	d := decodeData[api.TrafficListData](t, h.mustCall(trafficReq(api.TrafficListArgs{Group: "program"}, true)))
	if d.Accounts != api.AccountsOwn || len(d.Rows) != 1 || d.Rows[0].Program != "/usr/bin/curl" {
		t.Fatalf("an agent with show-other-users: %+v", d)
	}
}

// An agent's read of the bytes is an audit row, as its read of the
// connections is.
func TestConnectionTrafficReadByAnAgentIsAudited(t *testing.T) {
	f, _ := sampleTraffic(t, "")
	h := start(t, f.config(func(c *Config) { c.PeerOf = asUID(1000) }), nil)
	before, err := f.log.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.mustCall(trafficReq(api.TrafficListArgs{}, true))
	after, err := f.log.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if after.Rows != before.Rows+1 {
		t.Fatalf("audit rows %d, then %d; want one more", before.Rows, after.Rows)
	}
}

func TestConnectionTrafficRefusesBadArguments(t *testing.T) {
	f, _ := sampleTraffic(t, "")
	h := start(t, f.config(nil), nil)
	for name, args := range map[string]string{
		"an unknown field":            `{"verdict":"deny"}`,
		"a time that is not RFC 3339": `{"since":"1h"}`,
		"until before since":          `{"since":"2026-12-02T00:00:00Z","until":"2026-12-01T00:00:00Z"}`,
		"an unknown grouping":         `{"group":"server"}`,
		"a limit over a page":         `{"limit":10001}`,
		"a negative offset":           `{"offset":-1}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, h.mustCall(withArgs("connection traffic list", false, args)), out.CodeUsage)
		})
	}
}

func TestConnectionTrafficWithALogThatDidNotOpen(t *testing.T) {
	f := newFx(t, fxOpts{noLog: true})
	h := start(t, f.config(func(c *Config) { c.Audit = nil; c.LogProblem = errors.New("disk full") }), nil)
	wantCode(t, h.mustCall(trafficReq(api.TrafficListArgs{}, false)), out.LogFailed)
}

// Byte counts add up to their most, never wrap.
func TestAddBytesHoldsAtItsMost(t *testing.T) {
	if got := addBytes(^uint64(0)-1, 5); got != ^uint64(0) {
		t.Fatalf("addBytes = %d", got)
	}
	if got := addBytes(2, 3); got != 5 {
		t.Fatalf("addBytes = %d", got)
	}
}

// Only the row of a UDP connect is linked to its socket: a TCP connect or
// a UDP send with an address named by the sensor stays unmarked.
func TestObserverMarksTheRowOfASilentUDPConnect(t *testing.T) {
	st, _ := openLog(t)
	o := &Observer{Log: st}
	curl := sensor.Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: sensor.WhyProven}
	for i, ev := range []sensor.Event{
		{Cookie: 7, Protocol: 17, Port: 443},
		{Cookie: 8, Protocol: 6, Port: 443},
		{Cookie: 9, Protocol: 17, Port: 53, Send: true},
	} {
		ev.Seen, ev.UID, ev.Comm, ev.Program = time.Now(), 1000, "curl", curl
		ev.IP = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		o.Observe(ev)
	}
	deadline := time.Now().Add(10 * time.Second)
	for st.Stats().Written < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("stats %+v", st.Stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
	o.Silent([]uint64{7, 8, 9})
	p, err := st.Connections(context.Background(), store.ConnectionQuery{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []bool
	for _, r := range p.Rows {
		got = append(got, r.AddressCheck)
	}
	if len(got) != 3 || !got[0] || got[1] || got[2] {
		t.Fatalf("address checks %v; want only the UDP connect", got)
	}
}
