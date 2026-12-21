package linux

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/sgnd/zoyya/internal/sensor"
)

// rawEvent builds the bytes of one record as the C struct conn_event lays
// them out, from the offsets written beside each field in bpf/connect.c.
func rawEvent(family, proto uint16, addr []byte, port uint16) []byte {
	b := make([]byte, 96)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 12_340_000_000) // start_boottime
	le.PutUint64(b[8:], 77)             // cgroup_id
	le.PutUint64(b[16:], 99)            // cookie
	le.PutUint64(b[24:], 1234)          // exe_ino
	le.PutUint32(b[32:], 8<<20|1)       // exe_dev
	le.PutUint32(b[36:], 42)            // tgid
	le.PutUint32(b[40:], 43)            // tid
	le.PutUint32(b[44:], 1000)          // uid
	le.PutUint32(b[48:], 100)           // gid
	binary.BigEndian.PutUint16(b[52:], port)
	copy(b[56:72], addr)
	le.PutUint16(b[72:], family)
	le.PutUint16(b[74:], proto)
	copy(b[76:92], "curl\x00garbage")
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
		{"a short record", rawEvent(2, 6, nil, 1)[:95], "", 0, 0, true},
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
				ev.GID != 100 || ev.Comm != "curl" || ev.CgroupID != 77 || ev.Cookie != 99 || ev.Process != want.Process {
				t.Errorf("event %+v", ev)
			}
		})
	}
}

// The Go mirror of conn_event has the fields of the C type's BTF, in order,
// at the same offsets and with the same sizes.
func TestTheRecordMirrorsTheCType(t *testing.T) {
	spec := loadTestSpec(t)
	var st *btf.Struct
	if err := spec.Types.TypeByName("conn_event", &st); err != nil {
		t.Fatal(err)
	}
	goType := reflect.TypeFor[connEvent]()
	if uintptr(st.Size) != goType.Size() || goType.Size() != recordSize {
		t.Fatalf("C size %d, Go size %d, recordSize %d", st.Size, goType.Size(), recordSize)
	}
	if len(st.Members) != goType.NumField() {
		t.Fatalf("C has %d fields, Go %d", len(st.Members), goType.NumField())
	}
	for i, m := range st.Members {
		f := goType.Field(i)
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.EqualFold(strings.ReplaceAll(m.Name, "_", ""), f.Name) ||
			uintptr(m.Offset.Bytes()) != f.Offset || uintptr(size) != f.Type.Size() {
			t.Errorf("field %d: C %s at %d size %d, Go %s at %d size %d",
				i, m.Name, m.Offset.Bytes(), size, f.Name, f.Offset, f.Type.Size())
		}
	}
}
