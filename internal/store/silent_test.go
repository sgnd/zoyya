//go:build linux || darwin

package store

import (
	"context"
	"testing"
)

// udp is a UDP connect on socket, seen at t0 plus minutes.
func udp(minutes int, socket uint64, ip string) Connection {
	c := row(minutes, "1000", "/usr/bin/curl", "", ip, 443)
	c.Protocol, c.Socket = "udp", socket
	return c
}

func silent(t *testing.T, s *Store, sockets ...uint64) {
	t.Helper()
	if err := s.Silent(context.Background(), sockets); err != nil {
		t.Fatal(err)
	}
}

// checks lists the address check of each row, the oldest first.
func checks(t *testing.T, s *Store) []bool {
	t.Helper()
	p := list(t, s, ConnectionQuery{Follow: true})
	out := []bool{}
	for _, r := range p.Rows {
		out = append(out, r.AddressCheck)
	}
	return out
}

func sameChecks(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Only the row of a socket that closed with nothing sent is marked: not
// the row of another socket, nor a row with no socket.
func TestSilentMarksTheRowOfASocketThatSentNothing(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, udp(0, 7, "192.0.2.1"), udp(0, 8, "192.0.2.2"), row(0, "1000", "/usr/bin/curl", "", "192.0.2.3", 443))
	silent(t, s, 7)
	if got := checks(t, s); !sameChecks(got, []bool{true, false, false}) {
		t.Fatalf("address checks %v; want only the first row", got)
	}
}

// A folded row stands for several connects; it is marked only once every
// one of them closed with nothing sent.
func TestSilentMarksAFoldedRowOnlyWhenEveryRepeatSentNothing(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, udp(0, 1, "192.0.2.1"), udp(0, 2, "192.0.2.1"))
	if p := list(t, s, ConnectionQuery{}); len(p.Rows) != 1 {
		t.Fatalf("%d rows; want the second folded into the first", len(p.Rows))
	}
	silent(t, s, 1)
	if got := checks(t, s); !sameChecks(got, []bool{false}) {
		t.Fatalf("address checks %v after one of two repeats", got)
	}
	silent(t, s, 2)
	if got := checks(t, s); !sameChecks(got, []bool{true}) {
		t.Fatalf("address checks %v after both repeats", got)
	}
	observe(t, s, udp(0, 3, "192.0.2.1"))
	if got := checks(t, s); !sameChecks(got, []bool{false}) {
		t.Fatalf("address checks %v after a third repeat not known to be silent", got)
	}
}

// A socket is counted once, however often it is named, and a socket the
// log does not know changes nothing.
func TestSilentCountsASocketOnce(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, udp(0, 1, "192.0.2.1"), udp(0, 2, "192.0.2.1"))
	silent(t, s, 1, 1, 99)
	silent(t, s, 1)
	if got := checks(t, s); !sameChecks(got, []bool{false}) {
		t.Fatalf("address checks %v; socket 2 was never silent", got)
	}
}

// glibc connects one socket to each address it sorts: every row of that
// socket is marked.
func TestSilentMarksEveryConnectOfTheSocket(t *testing.T) {
	s := open(t, options(t))
	observe(t, s, udp(0, 5, "2001:db8::1"), udp(0, 5, "192.0.2.1"))
	silent(t, s, 5)
	if got := checks(t, s); !sameChecks(got, []bool{true, true}) {
		t.Fatalf("address checks %v; want both connects of the socket", got)
	}
}

// Version 4 adds the count of silent connects to each connection row. A
// log of version 3 keeps its rows, none of them marked.
func TestMigrationToVersion4KeepsTheRows(t *testing.T) {
	o := options(t)
	o.migrations = migrations[:3]
	s := open(t, o)
	observe(t, s, row(0, "1000", "/usr/bin/curl", "example.com", "192.0.2.1", 443),
		row(5, "1001", "/usr/bin/wget", "example.org", "192.0.2.2", 80))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	o.migrations = migrations
	s = open(t, o)
	p := list(t, s, ConnectionQuery{Follow: true})
	if len(p.Rows) != 2 || p.Rows[0].Host != "example.com" || p.Rows[1].Host != "example.org" ||
		p.Rows[0].AddressCheck || p.Rows[1].AddressCheck {
		t.Fatalf("rows after the migration %+v", p.Rows)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var v int
	if err := raw(t, o.Dir).QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 4 {
		t.Fatalf("version %d %v; want 4", v, err)
	}
}
