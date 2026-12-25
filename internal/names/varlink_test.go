package names

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// The frames below are the messages nss-resolve and systemd-resolved pass
// on io.systemd.Resolve, as systemd.varlink(7) and the interface describe
// them: one JSON object each, ended by a NUL byte.
const (
	resolveRequest = `{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"Denied.Example.","family":0,"flags":0}}` + "\x00"
	resolveReply   = `{"parameters":{"addresses":[{"ifindex":2,"family":2,"address":[192,0,2,10]},` +
		`{"ifindex":2,"family":10,"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1]}],"name":"cdn.example","flags":1}}` + "\x00"
	resolveError = `{"error":"io.systemd.Resolve.NoSuchResourceRecord","parameters":{}}` + "\x00"
)

const appUID = 1000

func request(stream uint64, frames string) Varlink {
	return Varlink{Request: true, Stream: stream, Client: curl, UID: appUID, Data: []byte(frames)}
}

func reply(stream uint64, frames string) Varlink {
	return Varlink{Stream: stream, UID: appUID, Data: []byte(frames)}
}

// A reply of the local resolver gives the program that asked the name it
// asked as its own, for each address, also when the resolver names the
// CNAME target: the names that matter are the ones the program asked for.
func TestTrackerTakesAResolverReply(t *testing.T) {
	tr := newTracker()
	tr.Varlink(request(9, resolveRequest), t0)
	tr.Varlink(reply(9, resolveReply), t0)
	for _, ip := range []string{"192.0.2.10", "2001:db8::1"} {
		if got := hosts(tr.Names(curl, netip.MustParseAddr(ip), t0)); !slices.Equal(got, []string{"denied.example own=true"}) {
			t.Fatalf("names of %s: %v", ip, got)
		}
	}
	if n, ign := tr.Counts(); n != 1 || ign != (Ignored{}) {
		t.Fatalf("counts %d %+v", n, ign)
	}
	if tr.Losses().Lost(appUID, t0) {
		t.Fatal("a reply that was read marked its account")
	}
}

// A reply gives no name without the request of its stream, and a request
// waits for one reply only.
func TestTrackerMatchesTheResolverRequest(t *testing.T) {
	tr := newTracker()
	tr.Varlink(request(9, resolveRequest), t0)
	tr.Varlink(reply(10, resolveReply), t0) // another stream
	ip := netip.MustParseAddr("192.0.2.10")
	if got := tr.Names(curl, ip, t0); len(got) != 0 {
		t.Fatalf("a reply on another stream gave %v", got)
	}
	if _, ign := tr.Counts(); ign.NoQuery != 1 {
		t.Fatalf("ignored %+v", ign)
	}
	tr.Varlink(reply(9, resolveError), t0) // ends the request
	tr.Varlink(reply(9, resolveReply), t0)
	if got := tr.Names(curl, ip, t0); len(got) != 0 {
		t.Fatalf("a second reply gave %v", got)
	}
	// A request that waited past its life gets no name either.
	tr.Varlink(request(11, resolveRequest), t0)
	tr.Varlink(reply(11, resolveReply), t0.Add(queryLife))
	if got := tr.Names(curl, ip, t0); len(got) != 0 {
		t.Fatalf("a late reply gave %v", got)
	}
}

// Messages that are not a host lookup give no name and mark nobody: the
// resolver's other methods, and a request for a name no rule can name.
func TestTrackerIgnoresOtherResolverMessages(t *testing.T) {
	tr := newTracker()
	for _, frames := range []string{
		`{"method":"io.systemd.Resolve.ResolveAddress","parameters":{"family":2,"address":[192,0,2,10]}}` + "\x00",
		`{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"bad name"}}` + "\x00",
		`{"method":"io.systemd.Resolve.ResolveHostname","parameters":{}}` + "\x00",
	} {
		tr.Varlink(request(9, frames), t0)
		tr.Varlink(reply(9, resolveReply), t0)
	}
	if got := tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0); len(got) != 0 {
		t.Fatalf("names %v", got)
	}
	if tr.Losses().Lost(appUID, t0) {
		t.Fatal("a message that is not a lookup marked its account")
	}
}

// A reply the sensor cannot read whole marks the account of the program
// it went to, and only that account: its names may be missing.
func TestTrackerMarksAnUnreadResolverReply(t *testing.T) {
	for name, v := range map[string]Varlink{
		"cut":        {Stream: 9, UID: appUID, Data: []byte(resolveReply[:40]), Cut: true},
		"unreadable": reply(9, `{"parameters":{"addresses":[{"family":2,"address":[192,0,2]}]}}`+"\x00"),
		"no end":     reply(9, resolveReply[:len(resolveReply)-1]),
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTracker()
			tr.Varlink(request(9, resolveRequest), t0)
			tr.Varlink(v, t0)
			if !tr.Losses().Lost(appUID, t0) {
				t.Fatal("the account was not marked")
			}
			if tr.Losses().Lost(appUID+1, t0) {
				t.Fatal("another account was marked")
			}
			if byWhy, _ := tr.Losses().Counts(); byWhy[WhyReply] != 1 {
				t.Fatalf("marks by why %v", byWhy)
			}
		})
	}
}

// Requests that wait are bounded per account, as DNS queries are: past it
// the account is marked, and another account still gets its names.
// A send of the resolver on a stream with no waiting request, such as its
// bus, marks nobody, also when it was cut.
func TestTrackerIgnoresResolverSendsWithoutARequest(t *testing.T) {
	tr := newTracker()
	tr.Varlink(Varlink{Stream: 9, UID: appUID, Data: []byte("\x6c\x02"), Cut: true}, t0)
	tr.Varlink(reply(9, "not json\x00"), t0)
	if tr.Losses().Lost(appUID, t0) {
		t.Fatal("a send that answers no request marked its account")
	}
}

func TestTrackerBoundsTheResolverRequests(t *testing.T) {
	tr := newTracker()
	for i := range QueriesPerAccount + 1 {
		tr.Varlink(request(uint64(100+i), resolveRequest), t0)
	}
	if !tr.Losses().Lost(appUID, t0) {
		t.Fatal("an account past its requests was not marked")
	}
	v := request(1, resolveRequest)
	v.UID, v.Client = appUID+1, other
	tr.Varlink(v, t0)
	r := reply(1, resolveReply)
	r.UID = appUID + 1
	tr.Varlink(r, t0)
	if got := hosts(tr.Names(other, netip.MustParseAddr("192.0.2.10"), t0)); !slices.Equal(got, []string{"denied.example own=true"}) {
		t.Fatalf("the other account's names %v", got)
	}
}

func FuzzTrackerVarlink(f *testing.F) {
	f.Add([]byte(resolveRequest), []byte(resolveReply))
	f.Add([]byte(resolveRequest), []byte(resolveError))
	f.Fuzz(func(t *testing.T, req, rep []byte) {
		tr := newTracker()
		tr.Varlink(Varlink{Request: true, Stream: 1, Client: curl, UID: appUID, Data: req}, t0)
		tr.Varlink(Varlink{Stream: 1, UID: appUID, Data: rep}, t0)
		for _, n := range tr.Names(curl, netip.MustParseAddr("192.0.2.10"), t0) {
			if _, ok := hostNameString(n.Host); !ok {
				t.Fatalf("a name no rule can name: %q", n.Host)
			}
		}
	})
}

// A request the resolver never answers, or whose reply the kernel could
// not keep, marks the asking account once it expires: its names may be
// missing, so it reads "unknown", never "no name". An answered request
// marks nothing.
func TestTrackerMarksAnUnansweredResolverRequest(t *testing.T) {
	tr := newTracker()
	tr.Varlink(request(9, resolveRequest), t0)
	b := request(10, resolveRequest)
	b.UID = appUID + 1
	tr.Varlink(b, t0)
	tr.Varlink(Varlink{Stream: 10, UID: appUID + 1, Data: []byte(resolveReply)}, t0)
	tr.Expire(t0.Add(queryLife - time.Nanosecond))
	if tr.Losses().Lost(appUID, t0) {
		t.Fatal("a request still waiting marked its account")
	}
	tr.Expire(t0.Add(queryLife))
	if !tr.Losses().Lost(appUID, t0.Add(queryLife)) {
		t.Fatal("an unanswered request did not mark its account")
	}
	if tr.Losses().Lost(appUID+1, t0.Add(queryLife)) {
		t.Fatal("an answered request marked its account")
	}
	if byWhy, _ := tr.Losses().Counts(); byWhy[WhyReply] != 1 {
		t.Fatalf("marks by why %v", byWhy)
	}
}
