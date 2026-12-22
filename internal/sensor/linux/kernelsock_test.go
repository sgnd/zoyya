package linux

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/sgnd/zoyya/internal/sensor"
)

// rawKernelUDP builds the iterator's output, as struct kernel_udp lays out
// each socket: cookie at 0, flags at 8, encap at 12.
func rawKernelUDP(socks ...kernelUDP) []byte {
	var b []byte
	for _, k := range socks {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint64(rec[0:], k.Cookie)
		binary.LittleEndian.PutUint32(rec[8:], k.Flags)
		rec[12] = k.Encap
		b = append(b, rec...)
	}
	return b
}

// Only a socket no hook saw counts as the kernel's own: a marked one does
// not, one a hook could not mark does not, and rxrpc's never does, even
// before any hook saw it. WireGuard (no encapsulation type here) and VXLAN
// (1) do.
func TestKernelSockets(t *testing.T) {
	raw := rawKernelUDP(
		kernelUDP{Cookie: 1},                       // WireGuard
		kernelUDP{Cookie: 2, Encap: 1},             // VXLAN
		kernelUDP{Cookie: 3, Flags: kudpMarked},    // a tunnel a hook saw
		kernelUDP{Cookie: 4, Flags: kudpUnmarked},  // seen, not marked
		kernelUDP{Cookie: 5, Encap: udpEncapRxRPC}, // rxrpc, bound, never sent
		kernelUDP{Cookie: 6, Flags: kudpMarked | kudpUnmarked, Encap: 3},
	)
	for _, full := range []bool{false, true} {
		ks, err := kernelSockets(raw, full)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ks.Cookies, []uint64{1, 2}) || ks.Full != full {
			t.Fatalf("full %v: %+v, want cookies 1 and 2", full, ks)
		}
	}
	if ks, err := kernelSockets(nil, false); err != nil || len(ks.Cookies) != 0 {
		t.Fatalf("no socket: %+v, %v", ks, err)
	}
}

func TestKernelSocketsRefusesWhatTheObjectDoesNotWrite(t *testing.T) {
	for name, raw := range map[string][]byte{
		"a short record":                    rawKernelUDP(kernelUDP{Cookie: 1})[:15],
		"a flag this build does not know":   rawKernelUDP(kernelUDP{Cookie: 1, Flags: 4}),
		"a second record cut short":         rawKernelUDP(kernelUDP{Cookie: 1}, kernelUDP{Cookie: 2})[:20],
		"a flag beside the ones it knows":   rawKernelUDP(kernelUDP{Cookie: 1, Flags: kudpMarked | 8}),
		"a known record before a bad flag":  rawKernelUDP(kernelUDP{Cookie: 1}, kernelUDP{Cookie: 2, Flags: 16}),
		"a record of another size entirely": make([]byte, 24),
	} {
		if ks, err := kernelSockets(raw, false); err == nil {
			t.Errorf("%s: read %+v", name, ks)
		}
	}
}

// Without the helper, each call of bpf_sk_storage_get in a connect or send
// program becomes "no mark", and nothing else changes: not the other calls,
// not the length (so no jump moves), not the programs of other types.
func TestWithoutMarks(t *testing.T) {
	sockAddr := asm.Instructions{
		asm.FnGetSocketCookie.Call(),
		asm.FnSkStorageGet.Call().WithSymbol("mark"),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.FnSkStorageGet.Call(),
		asm.Mov.Imm(asm.R0, 1).WithSymbol("out"),
		asm.Return(),
	}
	iter := asm.Instructions{asm.FnSkStorageGet.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return()}
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"connect": {Type: ebpf.CGroupSockAddr, Instructions: slices.Clone(sockAddr)},
		"iter":    {Type: ebpf.Tracing, Instructions: slices.Clone(iter)},
	}}
	withoutMarks(spec)
	got := spec.Programs["connect"].Instructions
	if len(got) != len(sockAddr) {
		t.Fatalf("%d instructions, want %d", len(got), len(sockAddr))
	}
	for i, ins := range got {
		want := sockAddr[i]
		if want.IsBuiltinCall() && want.Constant == int64(asm.FnSkStorageGet) {
			want = asm.Mov.Imm(asm.R0, 0)
		}
		if ins.OpCode != want.OpCode || ins.Constant != want.Constant || ins.Dst != want.Dst || ins.Symbol() != sockAddr[i].Symbol() {
			t.Errorf("instruction %d is %v (symbol %q), want %v", i, ins, ins.Symbol(), want)
		}
	}
	for i, ins := range spec.Programs["iter"].Instructions {
		if ins.OpCode != iter[i].OpCode || ins.Constant != iter[i].Constant {
			t.Errorf("the iterator changed at %d: %v", i, ins)
		}
	}
}

func TestKernelSocketsCheck(t *testing.T) {
	tests := []struct {
		name        string
		marks, iter error
		status      sensor.Status
		says        string
	}{
		{"both", nil, nil, sensor.OK, "lists the kernel's UDP sockets no hook saw"},
		{"no marks", errNoMarks, nil, sensor.Fail, "cannot mark the kernel's sockets (program type cgroup_sock_addr lacks helper bpf_sk_storage_get)"},
		{"no iterator", nil, errors.New("invalid argument"), sensor.Fail, "iterator does not load (invalid argument)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := kernelSocketsCheck(tt.marks, tt.iter)
			if c.Name != "kernel sockets" || c.Status != tt.status || !strings.Contains(c.Message, tt.says) {
				t.Fatalf("%+v", c)
			}
			if (c.Fix != "") != (tt.status == sensor.Fail) {
				t.Fatalf("%+v: a failed line has a fix, a passed one none", c)
			}
			if tt.status == sensor.Fail && !strings.Contains(c.Message, "will show as an unknown program") {
				t.Fatalf("%+v: the line says what it costs", c)
			}
		})
	}
}
