package names

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// MaxMessage is the most bytes of one DNS message that are read: the size
// the sensor copies from a packet. A longer answer over UDP is cut there,
// and still gives its names when its answer records end before the cut:
// the parser stops after them. Over TCP a message must be whole.
const MaxMessage = 1232

// maxRecords bounds the answer records one message may hold; a message
// with more gives no name.
const maxRecords = 64

// maxChain bounds the CNAME records followed from the question name.
const maxChain = 8

// maxName is the longest host name, as rules take it.
const maxName = 253

// Query is the question of one outgoing DNS query.
type Query struct {
	ID   uint16
	Name string // lower case, without the final dot
	Type dnsmessage.Type
}

// Addr is one address of an answer, with the time it may be kept.
type Addr struct {
	IP  netip.Addr
	TTL uint32 // seconds
}

// Answer is what one DNS answer says about the name it was asked.
type Answer struct {
	Query
	// Addrs are the A and AAAA records of the question name, and of the
	// names its CNAME records lead to: each maps to the question name. A
	// CNAME target is never a name of its own.
	Addrs []Addr
}

var errNotDNS = errors.New("not a DNS message this sensor reads")

// ParseQuery reads one DNS query: a standard query with one question.
func ParseQuery(msg []byte) (Query, error) {
	var p dnsmessage.Parser
	h, q, err := start(&p, msg)
	if err != nil {
		return Query{}, err
	}
	if h.Response {
		return Query{}, fmt.Errorf("%w: an answer where a query was expected", errNotDNS)
	}
	return q, nil
}

// ParseAnswer reads one DNS answer to a standard query with one question:
// the addresses it gives for that name. An answer with an error code
// gives none.
func ParseAnswer(msg []byte) (Answer, error) {
	var p dnsmessage.Parser
	h, q, err := start(&p, msg)
	if err != nil {
		return Answer{}, err
	}
	if !h.Response {
		return Answer{}, fmt.Errorf("%w: a query where an answer was expected", errNotDNS)
	}
	a := Answer{Query: q}
	if h.RCode != dnsmessage.RCodeSuccess {
		return a, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return Answer{}, err
	}
	type cname struct{ from, to string }
	var (
		cnames []cname
		addrs  []struct {
			owner string
			Addr
		}
	)
	for n := 0; ; n++ {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return Answer{}, err
		}
		if n == maxRecords {
			return Answer{}, fmt.Errorf("%w: more than %d answer records", errNotDNS, maxRecords)
		}
		owner, ok := hostName(rh.Name)
		if !ok || rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return Answer{}, err
			}
			continue
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return Answer{}, err
			}
			addrs = append(addrs, struct {
				owner string
				Addr
			}{owner, Addr{netip.AddrFrom4(r.A), rh.TTL}})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return Answer{}, err
			}
			addrs = append(addrs, struct {
				owner string
				Addr
			}{owner, Addr{netip.AddrFrom16(r.AAAA).Unmap(), rh.TTL}})
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return Answer{}, err
			}
			if to, ok := hostName(r.CNAME); ok {
				cnames = append(cnames, cname{owner, to})
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return Answer{}, err
			}
		}
	}
	// The names the question leads to: the question, then each CNAME
	// target whose owner is already in the chain, at most maxChain.
	chain := []string{q.Name}
	for grew := true; grew && len(chain) <= maxChain; {
		grew = false
		for _, c := range cnames {
			if contains(chain, c.from) && !contains(chain, c.to) && len(chain) <= maxChain {
				chain = append(chain, c.to)
				grew = true
			}
		}
	}
	for _, r := range addrs {
		if contains(chain, r.owner) {
			a.Addrs = append(a.Addrs, r.Addr)
		}
	}
	return a, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// start reads the header and the one question of msg.
func start(p *dnsmessage.Parser, msg []byte) (dnsmessage.Header, Query, error) {
	if len(msg) > MaxMessage {
		return dnsmessage.Header{}, Query{}, fmt.Errorf("%w: %d bytes, more than %d", errNotDNS, len(msg), MaxMessage)
	}
	h, err := p.Start(msg)
	if err != nil {
		return h, Query{}, err
	}
	if h.OpCode != 0 {
		return h, Query{}, fmt.Errorf("%w: opcode %d", errNotDNS, h.OpCode)
	}
	q, err := p.Question()
	if err != nil {
		return h, Query{}, err
	}
	if q.Class != dnsmessage.ClassINET {
		return h, Query{}, fmt.Errorf("%w: class %d", errNotDNS, q.Class)
	}
	name, ok := hostName(q.Name)
	if !ok {
		return h, Query{}, fmt.Errorf("%w: a question name that is not a host name", errNotDNS)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return h, Query{}, fmt.Errorf("%w: more than one question", errNotDNS)
	}
	return h, Query{ID: h.ID, Name: name, Type: q.Type}, nil
}

// hostName is n in lower case without its final dot, when it is a host
// name a rule can name: labels of letters, digits, hyphens and
// underscores, at most maxName bytes. Any other name is not one.
func hostName(n dnsmessage.Name) (string, bool) {
	return hostNameString(n.String())
}

// hostNameString is hostName for a name given as text.
func hostNameString(name string) (string, bool) {
	s := strings.TrimSuffix(strings.ToLower(name), ".")
	if s == "" || len(s) > maxName {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return s, true
}

// Unframe returns the DNS message of the first TCP segment of a query or
// an answer: after the two bytes of its length, and only when the whole
// message is in the segment.
func Unframe(seg []byte) ([]byte, error) {
	if len(seg) < 2 {
		return nil, fmt.Errorf("%w: a TCP segment of %d bytes", errNotDNS, len(seg))
	}
	n := int(binary.BigEndian.Uint16(seg))
	if n > len(seg)-2 {
		return nil, fmt.Errorf("%w: a message of %d bytes in a segment that holds %d", errNotDNS, n, len(seg)-2)
	}
	return seg[2 : 2+n], nil
}
