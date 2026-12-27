// Package geotest writes tiny country databases in the MaxMind DB format
// for tests, so no test needs the real DB-IP file. Only tests import it.
package geotest

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Built is the build_epoch every database this package writes holds:
// 2026-12-01T00:00:00Z.
const Built = 1796083200

// Bytes is an IPv6 database with 24-bit records that maps each network to
// its country code. An IPv4 network sits under ::/96, as in DB-IP's file.
func Bytes(networks map[string]string) []byte {
	type rec struct {
		node int // a node index, or -1
		data int // an offset into the data section, or -1
	}
	nodes := [][2]rec{{{-1, -1}, {-1, -1}}}
	var data []byte
	offsets := map[string]int{}
	// The same order every time, so the file is the same every time.
	keys := make([]string, 0, len(networks))
	for k := range networks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		code := networks[k]
		p := netip.MustParsePrefix(k)
		bits, a := p.Bits(), p.Addr().As16()
		if p.Addr().Is4() {
			a = [16]byte{}
			v4 := p.Addr().As4()
			copy(a[12:], v4[:])
			bits += 96
		}
		off, ok := offsets[code]
		if !ok {
			off = len(data)
			offsets[code] = off
			data = append(data, mapOf(pair("country", mapOf(pair("iso_code", str(code)))))...)
		}
		n := 0
		for i := range bits {
			bit := a[i/8] >> (7 - i%8) & 1
			if i == bits-1 {
				nodes[n][bit] = rec{-1, off}
				break
			}
			if nodes[n][bit].node < 0 {
				nodes = append(nodes, [2]rec{{-1, -1}, {-1, -1}})
				nodes[n][bit] = rec{len(nodes) - 1, -1}
			}
			n = nodes[n][bit].node
		}
	}
	count := len(nodes)
	var out []byte
	for _, n := range nodes {
		for _, r := range n {
			v := count // no data
			switch {
			case r.node >= 0:
				v = r.node
			case r.data >= 0:
				v = count + 16 + r.data
			}
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, mapOf(
		pair("node_count", num(6, uint64(count))),
		pair("record_size", num(5, 24)),
		pair("ip_version", num(5, 6)),
		pair("build_epoch", num(9, Built)),
		pair("database_type", str("DBIP-Country-Lite")),
	)...)
	return out
}

// File writes Bytes(networks) into a new file in a test folder and
// returns its path.
func File(t testing.TB, networks map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(path, Bytes(networks), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func str(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }

func pair(k string, v []byte) []byte { return append(str(k), v...) }

func mapOf(pairs ...[]byte) []byte {
	out := []byte{7<<5 | byte(len(pairs))}
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

// num is an unsigned number of type typ: 5 (uint16), 6 (uint32) or 9
// (uint64), in the bytes its type holds.
func num(typ int, v uint64) []byte {
	n := map[int]int{5: 2, 6: 4, 9: 8}[typ]
	var head []byte
	if typ > 7 {
		head = []byte{byte(n), byte(typ - 7)}
	} else {
		head = []byte{byte(typ)<<5 | byte(n)}
	}
	for i := n - 1; i >= 0; i-- {
		head = append(head, byte(v>>(8*i)))
	}
	return head
}
