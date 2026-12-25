package names

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// Varlink is one send on a unix stream between a program and the local
// resolver, systemd-resolved, which nss-resolve asks over varlink
// (io.systemd.Resolve). The sensor sees the program's requests and the
// resolver's replies; a name the resolver gives a program through them
// is the program's own, as a DNS answer on its own socket is.
type Varlink struct {
	// Request: the program's send. Otherwise the resolver's reply.
	Request bool
	// Stream names the connection, the same for a request and its reply.
	Stream uint64
	// Client is the program; known for a request only.
	Client sensor.ProcessKey
	// UID is the program's account.
	UID uint32
	// Data holds the bytes of the send, Cut whether it held more.
	Data []byte
	Cut  bool
}

// The method that resolves a host name, and how long a reply may hold.
const (
	resolveHostname = "io.systemd.Resolve.ResolveHostname"
	// maxReplyAddrs bounds the addresses one reply gives.
	maxReplyAddrs = 64
)

type resolving struct {
	name   string
	client sensor.ProcessKey
	uid    uint32
	until  time.Time
}

var errNotVarlink = errors.New("not a varlink message the sensor reads")

// Varlink takes one send between a program and the local resolver, seen
// at now. A request for a host name waits, per stream, for its reply,
// bounded as DNS queries are. A reply gives the name the program asked
// for each address it holds. A reply to a waiting request that cannot be
// read whole marks the account of the program that asked (WhyReply): its
// names may be missing. A send on a stream with no waiting request gives
// nothing and marks nobody.
func (t *Tracker) Varlink(v Varlink, now time.Time) {
	if v.Request {
		t.resolveRequest(v, now)
		return
	}
	t.Expire(now)
	w, ok := t.resolving[v.Stream]
	if !ok {
		// Not a reply to a request: the resolver's other streams.
		t.noQuery.Add(1)
		return
	}
	frames, rest := splitFrames(v.Data)
	if v.Cut || len(rest) > 0 {
		t.dropResolving(v.Stream, w)
		t.losses.Lose(w.uid, WhyReply, now)
		return
	}
	for _, f := range frames {
		addrs, more, err := parseReply(f)
		if err != nil {
			t.dropResolving(v.Stream, w)
			t.losses.Lose(w.uid, WhyReply, now)
			return
		}
		if len(addrs) > 0 {
			t.names.Add(1)
			t.maps.Add(w.client, w.name, addrs, now)
		}
		if !more {
			t.dropResolving(v.Stream, w)
			return
		}
	}
}

// Expire drops each request to the local resolver that waited past its
// life, and marks its account (WhyReply): its reply never came, or the
// kernel could not keep it, so its names may be missing.
func (t *Tracker) Expire(now time.Time) {
	for k, w := range t.resolving {
		if !w.until.After(now) {
			t.dropResolving(k, w)
			t.losses.Lose(w.uid, WhyReply, now)
		}
	}
}

func (t *Tracker) resolveRequest(v Varlink, now time.Time) {
	frames, _ := splitFrames(v.Data)
	for _, f := range frames {
		name, ok := parseRequest(f)
		if !ok {
			continue
		}
		if len(t.resolving) >= MaxQueries || t.held[v.UID] >= QueriesPerAccount {
			t.Expire(now)
			if len(t.resolving) >= MaxQueries || t.held[v.UID] >= QueriesPerAccount {
				t.tooMany.Add(1)
				t.losses.Lose(v.UID, WhyQueries, now)
				continue
			}
		}
		if old, ok := t.resolving[v.Stream]; ok {
			t.dropResolving(v.Stream, old)
		}
		t.resolving[v.Stream] = resolving{name: name, client: v.Client, uid: v.UID, until: now.Add(queryLife)}
		t.held[v.UID]++
	}
}

func (t *Tracker) dropResolving(stream uint64, w resolving) {
	delete(t.resolving, stream)
	if t.held[w.uid]--; t.held[w.uid] <= 0 {
		delete(t.held, w.uid)
	}
}

// splitFrames splits data into its messages, each ended by a NUL byte;
// rest is what follows the last one.
func splitFrames(data []byte) (frames [][]byte, rest []byte) {
	for {
		i := bytes.IndexByte(data, 0)
		if i < 0 {
			return frames, data
		}
		if i > 0 {
			frames = append(frames, data[:i])
		}
		data = data[i+1:]
	}
}

// parseRequest is the host name a request asks for, when it calls
// ResolveHostname with a name a rule can name.
func parseRequest(f []byte) (string, bool) {
	var m struct {
		Method     string `json:"method"`
		Parameters struct {
			Name string `json:"name"`
		} `json:"parameters"`
	}
	if json.Unmarshal(f, &m) != nil || m.Method != resolveHostname {
		return "", false
	}
	return hostNameString(m.Parameters.Name)
}

// parseReply reads one reply: the addresses it gives, none for an error,
// and whether more replies follow ("continues").
func parseReply(f []byte) (addrs []Addr, more bool, err error) {
	var m struct {
		Error      string `json:"error"`
		Continues  bool   `json:"continues"`
		Parameters struct {
			Addresses []struct {
				Family  int   `json:"family"`
				Address []int `json:"address"` // bytes; a []byte would read base64
			} `json:"addresses"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(f, &m); err != nil {
		return nil, false, errNotVarlink
	}
	if m.Error != "" {
		return nil, false, nil
	}
	if len(m.Parameters.Addresses) > maxReplyAddrs {
		return nil, false, errNotVarlink
	}
	for _, a := range m.Parameters.Addresses {
		var b [16]byte
		for i, x := range a.Address {
			if i >= len(b) || x < 0 || x > 255 {
				return nil, false, errNotVarlink
			}
			b[i] = byte(x)
		}
		var ip netip.Addr
		switch {
		case a.Family == afInet && len(a.Address) == 4:
			ip = netip.AddrFrom4([4]byte(b[:4]))
		case a.Family == afInet6 && len(a.Address) == 16:
			ip = netip.AddrFrom16(b).Unmap()
		default:
			return nil, false, errNotVarlink
		}
		addrs = append(addrs, Addr{IP: ip}) // the reply holds no TTL: the name is kept extraLife
	}
	return addrs, m.Continues, nil
}

// The address families of a reply.
const (
	afInet  = 2
	afInet6 = 10
)
