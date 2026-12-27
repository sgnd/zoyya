package linux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/sgnd/zoyya/internal/sensor"
)

// rawEvent builds the bytes of one connect record as the C struct
// conn_event lays them out, from the offsets written beside each field in
// bpf/sensor.c.
func rawEvent(family, proto uint16, addr []byte, port uint16) []byte {
	b := make([]byte, 128)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 12_340_000_000)  // start_boottime
	le.PutUint64(b[8:], 77)              // cgroup_id
	le.PutUint64(b[16:], 99)             // cookie
	le.PutUint64(b[24:], 4026531840)     // netns
	le.PutUint64(b[32:], 20_000_000_000) // time
	le.PutUint64(b[40:], 1234)           // exe_ino
	le.PutUint32(b[48:], 8<<20|1)        // exe_dev
	le.PutUint32(b[52:], 42)             // tgid
	le.PutUint32(b[56:], 43)             // tid
	le.PutUint32(b[60:], 1000)           // uid
	le.PutUint32(b[64:], 100)            // gid
	binary.BigEndian.PutUint16(b[68:], port)
	copy(b[72:88], addr)
	le.PutUint16(b[88:], family)
	le.PutUint16(b[90:], proto)
	copy(b[92:108], "curl\x00garbage")
	le.PutUint32(b[112:], connConnect) // kind
	le.PutUint64(b[120:], 555)         // mptcp_cookie
	return b
}

// withFlags sets the flags of a connect record.
func withFlags(b []byte, flags uint32) []byte {
	binary.LittleEndian.PutUint32(b[108:], flags)
	return b
}

// withKind sets the kind of a connect record.
func withKind(b []byte, kind uint32) []byte {
	binary.LittleEndian.PutUint32(b[112:], kind)
	return b
}

func TestDecodeRecord(t *testing.T) {
	tests := []struct {
		name   string
		raw    []byte
		ip     string
		port   uint16
		proto  uint8
		failed bool
	}{
		{"TCP over IPv4", rawEvent(2, 6, []byte{192, 0, 2, 1}, 443), "192.0.2.1", 443, 6, false},
		{"UDP over IPv6", rawEvent(10, 17, netip.MustParseAddr("2001:db8::53").AsSlice(), 53), "2001:db8::53", 53, 17, false},
		{"an unknown family", rawEvent(1, 6, nil, 1), "", 0, 0, true},
		{"a short record", rawEvent(2, 6, nil, 1)[:127], "", 0, 0, true},
		{"a long record", append(rawEvent(2, 6, nil, 1), 0), "", 0, 0, true},
		{"a flag this build does not know", withFlags(rawEvent(2, 6, nil, 1), 32), "", 0, 0, true},
		{"a kind this build does not know", withKind(rawEvent(2, 6, nil, 1), 3), "", 0, 0, true},
		{"no kind", withKind(rawEvent(2, 6, nil, 1), 0), "", 0, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := decodeRecord(tt.raw)
			if tt.failed {
				if err == nil {
					t.Fatalf("decoded %+v", r)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := sensor.Kernel{Process: sensor.ProcessKey{PID: 42, Start: 12_340_000_000}, ExeDev: 8<<20 | 1, ExeIno: 1234}
			if r.kernel != want {
				t.Errorf("kernel %+v, want %+v", r.kernel, want)
			}
			ev := r.event
			if ev.IP.String() != tt.ip || ev.Port != tt.port || ev.Protocol != tt.proto || ev.UID != 1000 ||
				ev.GID != 100 || ev.Comm != "curl" || ev.CgroupID != 77 || ev.Cookie != 99 || ev.Netns != 4026531840 ||
				ev.Process != want.Process || ev.Send {
				t.Errorf("event %+v", ev)
			}
			if r.time != 20_000_000_000 {
				t.Errorf("time %d", r.time)
			}
		})
	}
}

// The flags of a connect record become the kernel's facts for the proof,
// and the facts of the socket and the task in the event. The MPTCP
// socket's cookie is the record's, also without the flag (it is 0 there in
// the kernel's records).
func TestDecodeRecordFlags(t *testing.T) {
	tests := []struct {
		flags                         uint32
		noRecord, exeSwaps            bool
		kernelSocket, kthread, subflo bool
	}{
		{0, false, false, false, false, false},
		{connNoExecRecord, true, false, false, false, false},
		{connExeChanged, false, true, false, false, false},
		{connKernelSocket, false, false, true, false, false},
		{connKernelThread, false, false, false, true, false},
		{connMPTCP | connKernelSocket, false, false, true, false, true},
		{connFlags, true, true, true, true, true},
	}
	for _, tt := range tests {
		r, err := decodeRecord(withFlags(rawEvent(2, 6, []byte{192, 0, 2, 1}, 443), tt.flags))
		if err != nil {
			t.Fatal(err)
		}
		if r.kernel.NoExecRecord != tt.noRecord || r.kernel.ExeChanged != tt.exeSwaps {
			t.Errorf("flags %#x: kernel %+v", tt.flags, r.kernel)
		}
		ev := r.event
		if ev.KernelSocket != tt.kernelSocket || ev.KernelThread != tt.kthread || ev.MPTCP != tt.subflo || ev.MPTCPCookie != 555 {
			t.Errorf("flags %#x: event %+v", tt.flags, ev)
		}
	}
}

// A send record is a send; its other fields read as a connect's.
func TestDecodeRecordOfASend(t *testing.T) {
	r, err := decodeRecord(withKind(rawEvent(10, 17, netip.MustParseAddr("2001:db8::53").AsSlice(), 53), connSend))
	if err != nil {
		t.Fatal(err)
	}
	if !r.event.Send || r.event.Port != 53 || r.event.Protocol != 17 || r.event.Process.PID != 42 {
		t.Fatalf("event %+v, want a send of process 42 to port 53", r.event)
	}
}

// rawProc builds the bytes of one process record as struct proc_event lays
// them out.
func rawProc(kind uint32) []byte {
	b := make([]byte, 64)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 12_340_000_000) // start
	le.PutUint64(b[8:], 5_000_000_000)  // parent_start
	le.PutUint64(b[16:], 1234)          // exe_ino
	le.PutUint64(b[24:], 99)            // time
	le.PutUint32(b[32:], 8<<20|1)       // exe_dev
	le.PutUint32(b[36:], 42)            // tgid
	le.PutUint32(b[40:], 7)             // parent_tgid
	le.PutUint32(b[44:], kind)
	copy(b[48:64], "git\x00garbage")
	return b
}

func TestDecodeProcRecord(t *testing.T) {
	p, err := decodeProcRecord(rawProc(procExec))
	if err != nil {
		t.Fatal(err)
	}
	want := sensor.Kernel{Process: sensor.ProcessKey{PID: 42, Start: 12_340_000_000}, ExeDev: 8<<20 | 1, ExeIno: 1234}
	if p.kind != procExec || p.kernel != want || p.comm != "git" || p.parent != (sensor.ProcessKey{}) {
		t.Errorf("exec %+v", p)
	}
	p, err = decodeProcRecord(rawProc(procFork))
	if err != nil {
		t.Fatal(err)
	}
	if p.kind != procFork || p.kernel.Process != want.Process || p.kernel.ExeIno != 0 ||
		p.parent != (sensor.ProcessKey{PID: 7, Start: 5_000_000_000}) {
		t.Errorf("fork %+v", p)
	}
	for _, raw := range [][]byte{rawProc(3), rawProc(0), rawProc(procExec)[:63]} {
		if p, err := decodeProcRecord(raw); err == nil {
			t.Errorf("decoded %+v", p)
		}
	}
}

// The Go mirrors have the fields of the C types' BTF, in order, at the same
// offsets and with the same sizes: the records, the key and value of the
// exec map, and the values of the sock map and the bytes map.
func TestTheMirrorsMatchTheCTypes(t *testing.T) {
	spec := loadTestSpec(t)
	compareStruct(t, spec, "conn_event", reflect.TypeFor[connEvent](), recordSize)
	compareStruct(t, spec, "proc_event", reflect.TypeFor[procEvent](), procRecordSize)
	compareStruct(t, spec, "proc_key", reflect.TypeFor[execKey](), 16)
	compareStruct(t, spec, "exec_entry", reflect.TypeFor[execEntry](), 32)
	compareStruct(t, spec, "sock_entry", reflect.TypeFor[sockEntry](), 144)
	compareStruct(t, spec, "byte_count", reflect.TypeFor[byteCount](), 24)
	compareStruct(t, spec, "kernel_udp", reflect.TypeFor[kernelUDP](), 16)
	compareStruct(t, spec, "dns_event", reflect.TypeFor[dnsEvent](), dnsRecordSize)
	compareStruct(t, spec, "resolver_event", reflect.TypeFor[resolverEvent](), resolverRecordSize)
	compareStruct(t, spec, "fail_state", reflect.TypeFor[failState](), 16)
	compareStruct(t, spec, "standing_key4", reflect.TypeFor[standingKey4](), 8)
	compareStruct(t, spec, "standing_key6", reflect.TypeFor[standingKey6](), 20)
	compareStruct(t, spec, "standing_value", reflect.TypeFor[standingValue](), 4+2*standingPortBytes)
}

func compareStruct(t *testing.T, spec *ebpf.CollectionSpec, name string, goType reflect.Type, size uintptr) {
	t.Helper()
	var st *btf.Struct
	if err := spec.Types.TypeByName(name, &st); err != nil {
		t.Fatal(err)
	}
	if uintptr(st.Size) != goType.Size() || goType.Size() != size {
		t.Fatalf("%s: C size %d, Go size %d, want %d", name, st.Size, goType.Size(), size)
	}
	if len(st.Members) != goType.NumField() {
		t.Fatalf("%s: C has %d fields, Go %d", name, len(st.Members), goType.NumField())
	}
	for i, m := range st.Members {
		f := goType.Field(i)
		msize, err := btf.Sizeof(m.Type)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.EqualFold(strings.ReplaceAll(m.Name, "_", ""), f.Name) ||
			uintptr(m.Offset.Bytes()) != f.Offset || uintptr(msize) != f.Type.Size() {
			t.Errorf("%s field %d: C %s at %d size %d, Go %s at %d size %d",
				name, i, m.Name, m.Offset.Bytes(), msize, f.Name, f.Offset, f.Type.Size())
		}
	}
}

// procBytes encodes e as the ring carries it.
func procBytes(t *testing.T, e procEvent) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, e); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type sliceSink []sensor.Event

func (s *sliceSink) Observe(ev sensor.Event) { *s = append(*s, ev) }

// The records of the ring, in the kernel's order: the first process (read
// at start) forks git, git forks a child that runs curl, and curl connects.
// The connect's event has curl proven with its hash, git (with its hash)
// and the first process as its parents, and the chain whole. A parent whose exec could not be proven (it
// ended before its record was read) is in the chain without a path.
func TestHandleRecordGivesEachConnectItsParents(t *testing.T) {
	const s = 1_000_000_000
	gitFile := sensor.FileID{Dev: 0x801, Ino: 40}
	host := fakeProcs{
		procs: map[uint32]fakeProc{
			7:  {exe: exeAt("/usr/bin/git", gitFile, 5*s/sensor.TickNS)},
			42: {exe: exeAt("/usr/bin/curl", curlID, 12_340_000_000/sensor.TickNS)},
		},
		files:  map[string]sensor.FileID{"/usr/bin/git": gitFile, "/usr/bin/curl": curlID},
		hashes: map[sensor.FileID]string{gitFile: "6769", curlID: "6375"},
	}
	l := sensor.NewLineage(16)
	l.Seed(sensor.ProcessKey{PID: 1, Start: 2 * sensor.TickNS}, sensor.Program{Path: "/sbin/init", Shown: "/sbin/init", Why: sensor.WhyProven}, "init", true)
	var sink sliceSink
	lost := uint64(0)
	curlConnect := rawEvent(2, 6, []byte{192, 0, 2, 1}, 443)
	binary.LittleEndian.PutUint64(curlConnect[40:], 30) // exe_ino: curl's file
	recs := &records{host: host, lineage: l, sink: &sink, procLost: func() (uint64, error) { return lost, nil }}
	raws := [][]byte{
		procBytes(t, procEvent{Kind: procFork, Tgid: 7, Start: 5 * s, ParentTgid: 1, ParentStart: 2 * sensor.TickNS}),
		procBytes(t, procEvent{Kind: procExec, Tgid: 7, Start: 5 * s, ExeDev: 8<<20 | 1, ExeIno: 40, Comm: [16]byte{'g', 'i', 't'}}),
		procBytes(t, procEvent{Kind: procFork, Tgid: 42, Start: 12_340_000_000, ParentTgid: 7, ParentStart: 5 * s}),
		procBytes(t, procEvent{Kind: procExec, Tgid: 42, Start: 12_340_000_000, ExeDev: 8<<20 | 1, ExeIno: 30, Comm: [16]byte{'c', 'u', 'r', 'l'}}),
		curlConnect,
	}
	for _, raw := range raws {
		if err := recs.handle(raw, time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
	}
	if len(sink) != 1 {
		t.Fatalf("%d events, want 1", len(sink))
	}
	ev := sink[0]
	if len(ev.Parents) != 2 || ev.Parents[0].Program.Path != "/usr/bin/git" || ev.Parents[0].Comm != "git" ||
		ev.Parents[1].Program.Path != "/sbin/init" || !ev.ParentsKnown || !ev.Seen.Equal(time.Unix(1, 0)) {
		t.Fatalf("event %+v; want git and init as parents, the chain whole", ev)
	}
	if ev.Program.Path != "/usr/bin/curl" || ev.Program.Hash != "6375" || ev.Parents[0].Program.Hash != "6769" {
		t.Fatalf("program %+v, parent's hash %q; want curl proven, each with its own file's hash", ev.Program, ev.Parents[0].Program.Hash)
	}
	// git ends: a new exec record of curl's parent can no longer be proven.
	delete(host.procs, 7)
	if err := recs.handle(procBytes(t, procEvent{Kind: procExec, Tgid: 7, Start: 5 * s, ExeDev: 8<<20 | 1, ExeIno: 40}),
		time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := recs.handle(rawEvent(2, 6, []byte{192, 0, 2, 1}, 443), time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if p := sink[1].Parents[0].Program; p.Path != "" || p.Why != sensor.WhyGone {
		t.Fatalf("parent %+v; want no path", p)
	}
	if err := recs.handle(make([]byte, 80), time.Unix(3, 0)); err == nil {
		t.Fatal("a record of 80 bytes was taken")
	}
}

// When a process record was lost, the next connect finds every parent not
// known: any of them may have run the exec whose record was lost. A count
// that cannot be read counts as a loss; a count that did not grow changes
// nothing.
func TestALostProcessRecordMakesParentsNotKnown(t *testing.T) {
	const s = 1_000_000_000
	gitFile := sensor.FileID{Dev: 0x801, Ino: 40}
	host := fakeProcs{
		procs: map[uint32]fakeProc{7: {exe: exeAt("/usr/bin/git", gitFile, 5*s/sensor.TickNS)}},
		files: map[string]sensor.FileID{"/usr/bin/git": gitFile},
	}
	for _, tt := range []struct {
		name  string
		lost  func() (uint64, error)
		known bool
	}{
		{"the count grew", func() (uint64, error) { return 1, nil }, false},
		{"the count cannot be read", func() (uint64, error) { return 0, errors.New("bad file descriptor") }, false},
		{"the count did not grow", func() (uint64, error) { return 0, nil }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := sensor.NewLineage(16)
			l.Seed(sensor.ProcessKey{PID: 1, Start: 2 * sensor.TickNS},
				sensor.Program{Path: "/sbin/init", Shown: "/sbin/init", Why: sensor.WhyProven}, "init", true)
			var sink sliceSink
			recs := &records{host: host, lineage: l, sink: &sink, procLost: tt.lost}
			for _, raw := range [][]byte{
				procBytes(t, procEvent{Kind: procFork, Tgid: 7, Start: 5 * s, ParentTgid: 1, ParentStart: 2 * sensor.TickNS}),
				procBytes(t, procEvent{Kind: procExec, Tgid: 7, Start: 5 * s, ExeDev: 8<<20 | 1, ExeIno: 40}),
				// 41 forked by git: in the first two cases its exec record is the one lost.
				procBytes(t, procEvent{Kind: procFork, Tgid: 41, Start: 6 * s, ParentTgid: 7, ParentStart: 5 * s}),
				procBytes(t, procEvent{Kind: procFork, Tgid: 42, Start: 12_340_000_000, ParentTgid: 41, ParentStart: 6 * s}),
				rawEvent(2, 6, []byte{192, 0, 2, 1}, 443),
			} {
				if err := recs.handle(raw, time.Unix(1, 0)); err != nil {
					t.Fatal(err)
				}
			}
			ps := sink[0].Parents
			want := []string{"/usr/bin/git", "/usr/bin/git", "/sbin/init"} // 41 runs git's program until its exec
			if len(ps) != len(want) || !sink[0].ParentsKnown {
				t.Fatalf("parents %+v known %v", ps, sink[0].ParentsKnown)
			}
			for i, p := range ps {
				if tt.known && p.Program.Path != want[i] || !tt.known && p.Program.Why != sensor.WhyRecordLost {
					t.Errorf("parent %d: %+v; want %s", i, p.Program, map[bool]string{true: want[i], false: "not known"}[tt.known])
				}
			}
		})
	}
}
