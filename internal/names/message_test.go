package names

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// rr is one answer record for a test message.
type rr struct {
	name string
	typ  dnsmessage.Type
	val  string // an address, or a CNAME target
	ttl  uint32
}

// message builds a DNS message: a query when answer is false, else an
// answer with rcode and the records rrs.
func message(t testing.TB, id uint16, qname string, qtype dnsmessage.Type, answer bool, rcode dnsmessage.RCode, rrs ...rr) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: answer, RCode: rcode, RecursionDesired: true})
	b.EnableCompression()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(b.StartQuestions())
	must(b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(qname), Type: qtype, Class: dnsmessage.ClassINET}))
	must(b.StartAnswers())
	for _, r := range rrs {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(r.name), Class: dnsmessage.ClassINET, TTL: r.ttl}
		switch r.typ {
		case dnsmessage.TypeA:
			must(b.AResource(h, dnsmessage.AResource{A: netip.MustParseAddr(r.val).As4()}))
		case dnsmessage.TypeAAAA:
			must(b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(r.val).As16()}))
		case dnsmessage.TypeCNAME:
			must(b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(r.val)}))
		case dnsmessage.TypeTXT:
			must(b.TXTResource(h, dnsmessage.TXTResource{TXT: []string{r.val}}))
		}
	}
	msg, err := b.Finish()
	must(err)
	return msg
}

func query(t testing.TB, id uint16, qname string) []byte {
	return message(t, id, qname, dnsmessage.TypeA, false, dnsmessage.RCodeSuccess)
}

func TestParseQuery(t *testing.T) {
	q, err := ParseQuery(query(t, 7, "Allowed.Example."))
	if err != nil {
		t.Fatal(err)
	}
	if q != (Query{ID: 7, Name: "allowed.example", Type: dnsmessage.TypeA}) {
		t.Fatalf("query %+v", q)
	}
	if _, err := ParseQuery(message(t, 7, "a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess)); err == nil {
		t.Fatal("an answer was read as a query")
	}
}

// The addresses of the question name and of the names its CNAME chain
// leads to all map to the question name; a record of another name does not.
func TestParseAnswerFollowsTheCNAMEChain(t *testing.T) {
	msg := message(t, 9, "www.allowed.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess,
		rr{"www.allowed.example.", dnsmessage.TypeCNAME, "edge.cdn.example.", 300},
		rr{"edge.cdn.example.", dnsmessage.TypeCNAME, "a1.cdn.example.", 60},
		rr{"a1.cdn.example.", dnsmessage.TypeA, "192.0.2.10", 20},
		rr{"a1.cdn.example.", dnsmessage.TypeAAAA, "2001:db8::10", 30},
		rr{"other.example.", dnsmessage.TypeA, "192.0.2.66", 20},
		rr{"www.allowed.example.", dnsmessage.TypeTXT, "x", 20},
	)
	a, err := ParseAnswer(msg)
	if err != nil {
		t.Fatal(err)
	}
	want := []Addr{{netip.MustParseAddr("192.0.2.10"), 20}, {netip.MustParseAddr("2001:db8::10"), 30}}
	if a.Name != "www.allowed.example" || a.ID != 9 || !slices.Equal(a.Addrs, want) {
		t.Fatalf("answer %+v, want %v for www.allowed.example", a, want)
	}
}

// A CNAME record whose owner is not on the chain adds nothing, and the
// chain stops after maxChain names.
func TestParseAnswerChainBounds(t *testing.T) {
	stray := message(t, 1, "a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess,
		rr{"x.example.", dnsmessage.TypeCNAME, "y.example.", 5},
		rr{"y.example.", dnsmessage.TypeA, "192.0.2.1", 5})
	if a, err := ParseAnswer(stray); err != nil || len(a.Addrs) != 0 {
		t.Fatalf("answer %+v, %v; want no address", a, err)
	}
	var rrs []rr
	for i := range maxChain + 2 {
		rrs = append(rrs, rr{"c" + string(rune('a'+i)) + ".example.", dnsmessage.TypeCNAME, "c" + string(rune('a'+i+1)) + ".example.", 5})
	}
	rrs[0].name = "q.example."
	last := "c" + string(rune('a'+maxChain+2)) + ".example."
	rrs = append(rrs, rr{last, dnsmessage.TypeA, "192.0.2.2", 5})
	if a, err := ParseAnswer(message(t, 1, "q.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess, rrs...)); err != nil || len(a.Addrs) != 0 {
		t.Fatalf("answer %+v, %v; want no address past the chain's bound", a, err)
	}
}

func TestParseAnswerRefuses(t *testing.T) {
	var many []rr
	for range maxRecords + 1 {
		many = append(many, rr{"a.example.", dnsmessage.TypeA, "192.0.2.1", 5})
	}
	tests := map[string][]byte{
		"a query":           query(t, 1, "a.example."),
		"too many records":  message(t, 1, "a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess, many...),
		"a name not a host": message(t, 1, "a b.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess),
		"too long":          make([]byte, MaxMessage+1),
		"empty":             nil,
		"cut":               message(t, 1, "a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess, rr{"a.example.", dnsmessage.TypeA, "192.0.2.1", 5})[:30],
	}
	for name, msg := range tests {
		if a, err := ParseAnswer(msg); err == nil {
			t.Errorf("%s: answer %+v", name, a)
		}
	}
	// An answer with an error code is read, with no address.
	a, err := ParseAnswer(message(t, 1, "a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeNameError,
		rr{"a.example.", dnsmessage.TypeA, "192.0.2.1", 5}))
	if err != nil || len(a.Addrs) != 0 {
		t.Fatalf("an NXDOMAIN answer gave %+v, %v", a, err)
	}
}

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":                   "example.com",
		"_dmarc.example.":                "_dmarc.example",
		"xn--bcher-kva.ex.":              "xn--bcher-kva.ex",
		"a b.example.":                   "",
		"a\x00.example.":                 "",
		".":                              "",
		strings.Repeat("a.", 127) + "b.": "",
	} {
		n, err := dnsmessage.NewName(in)
		if err != nil {
			if want != "" {
				t.Fatalf("%q: %v", in, err)
			}
			continue
		}
		got, ok := hostName(n)
		if got != want || ok != (want != "") {
			t.Errorf("hostName(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestUnframe(t *testing.T) {
	msg := query(t, 3, "a.example.")
	seg := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	seg = append(seg, msg...)
	got, err := Unframe(seg)
	if err != nil || string(got) != string(msg) {
		t.Fatalf("Unframe: %v", err)
	}
	if _, err := Unframe(seg[:len(seg)-1]); err == nil {
		t.Fatal("a message longer than its segment was taken")
	}
	if _, err := Unframe([]byte{0}); err == nil {
		t.Fatal("a segment of one byte was taken")
	}
}

// The parsers take any bytes without a panic, and what they give holds
// the bounds the maps rely on.
func FuzzParseAnswer(f *testing.F) {
	f.Add(message(f, 9, "www.a.example.", dnsmessage.TypeA, true, dnsmessage.RCodeSuccess,
		rr{"www.a.example.", dnsmessage.TypeCNAME, "b.example.", 300}, rr{"b.example.", dnsmessage.TypeA, "192.0.2.1", 5}))
	f.Add(query(f, 1, "a.example."))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, msg []byte) {
		if q, err := ParseQuery(msg); err == nil && (q.Name == "" || len(q.Name) > maxName) {
			t.Fatalf("query %+v", q)
		}
		a, err := ParseAnswer(msg)
		if err != nil {
			return
		}
		if a.Name == "" || len(a.Name) > maxName || len(a.Addrs) > maxRecords {
			t.Fatalf("answer %+v", a)
		}
		for _, ad := range a.Addrs {
			if !ad.IP.IsValid() || ad.IP.Is4In6() {
				t.Fatalf("address %v", ad.IP)
			}
		}
		if _, err := Unframe(msg); err != nil && len(msg) >= 2 && int(binary.BigEndian.Uint16(msg)) <= len(msg)-2 {
			t.Fatalf("Unframe refused a whole message: %v", err)
		}
	})
}
