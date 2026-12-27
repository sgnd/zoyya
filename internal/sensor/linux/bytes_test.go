package linux

import (
	"reflect"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// Each read gives what a socket sent and received since the read before,
// never the same bytes twice; a count that did not grow marks the socket
// idle, and once its entry is gone a new entry counts from zero.
func TestByteDeltasCountEachByteOnce(t *testing.T) {
	var d byteDeltas
	got, idle := d.step(map[uint64]byteCount{1: {Up: 100, Down: 10, UID: 501}, 2: {Up: 5, UID: 0}})
	want := []sockDelta{{cookie: 1, uid: 501, up: 100, down: 10}, {cookie: 2, uid: 0, up: 5}}
	if !reflect.DeepEqual(got, want) || len(idle) != 0 {
		t.Fatalf("first read %+v idle %v; want %+v", got, idle, want)
	}
	got, idle = d.step(map[uint64]byteCount{1: {Up: 150, Down: 10, UID: 501}, 2: {Up: 5, UID: 0}})
	if want := []sockDelta{{cookie: 1, uid: 501, up: 50}}; !reflect.DeepEqual(got, want) || !reflect.DeepEqual(idle, []uint64{2}) {
		t.Fatalf("second read %+v idle %v; want %+v and 2 idle", got, idle, want)
	}
	d.forget(2) // its entry was removed
	got, _ = d.step(map[uint64]byteCount{1: {Up: 150, Down: 10, UID: 501}, 2: {Up: 7, UID: 0}})
	if want := []sockDelta{{cookie: 2, uid: 0, up: 7}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after the removal %+v; want %+v", got, want)
	}
}

// A count lower than the last read is an entry the LRU dropped and the
// program made again: it counts from zero, never as a huge wrapped number.
func TestByteDeltasAfterAnEntryWasMadeAgain(t *testing.T) {
	var d byteDeltas
	d.step(map[uint64]byteCount{9: {Up: 1000, Down: 1000}})
	got, _ := d.step(map[uint64]byteCount{9: {Up: 40, Down: 2000}})
	if want := []sockDelta{{cookie: 9, up: 40, down: 2000}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v; want %+v", got, want)
	}
}

// A socket no longer in the map is forgotten, so the table of the last
// read never holds more than one map's worth.
func TestByteDeltasForgetSocketsNotRead(t *testing.T) {
	var d byteDeltas
	d.step(map[uint64]byteCount{1: {Up: 1}, 2: {Up: 1}})
	d.step(map[uint64]byteCount{2: {Up: 2}})
	if _, ok := d.last[1]; ok || len(d.last) != 1 {
		t.Fatalf("last %+v; want socket 1 forgotten", d.last)
	}
}

// The owner cache is bounded: past max the socket put first goes first,
// and putting a socket again changes its owner without taking a place.
func TestOwnersAreBounded(t *testing.T) {
	o := newSockOwners(2)
	o.put(1, owner{comm: "a"})
	o.put(2, owner{comm: "b"})
	o.put(1, owner{comm: "a2"})
	o.put(3, owner{comm: "c"})
	if _, ok := o.get(1); ok {
		t.Error("socket 1 was kept past the bound")
	}
	for c, want := range map[uint64]string{2: "b", 3: "c"} {
		if w, ok := o.get(c); !ok || w.comm != want {
			t.Errorf("socket %d: %+v %v; want %s", c, w, ok, want)
		}
	}
	if len(o.of) != 2 {
		t.Errorf("%d owners kept; want 2", len(o.of))
	}
}

// A socket's bytes count for the program of its last connect or send the
// reader saw, else for the kernel's last connect of it, else for an
// unknown program of the socket's owner, never for another socket's.
func TestTrafficTakesTheOwnerOfEachSocket(t *testing.T) {
	curl := sensor.Program{Path: "/usr/bin/curl", Why: sensor.WhyProven}
	dig := sensor.Program{Path: "/usr/bin/dig", Why: sensor.WhyProven}
	own := newSockOwners(8)
	own.put(1, owner{program: curl, comm: "curl", uid: 501})
	find := func(c uint64) (owner, bool) {
		if c == 2 {
			return owner{program: dig, comm: "dig", uid: 502}, true
		}
		return owner{}, false
	}
	at := time.Unix(1_800_000_000, 0)
	got := traffic([]sockDelta{{cookie: 1, uid: 0, up: 1}, {cookie: 2, uid: 0, down: 2}, {cookie: 3, uid: 33, up: 3}},
		own, find, sensor.Traffic{At: at})
	want := []sensor.Traffic{
		{At: at, Program: curl, Comm: "curl", UID: 501, Up: 1},
		{At: at, Program: dig, Comm: "dig", UID: 502, Down: 2},
		{At: at, Program: sensor.Program{Why: sensor.WhyGone}, UID: 33, Up: 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}
