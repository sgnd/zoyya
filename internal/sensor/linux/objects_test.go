package linux

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// bpfDir is the folder of the eBPF sources, from this package.
const bpfDir = "../../../bpf"

// program is what the object says of one program: its type, its hook, and
// the one value its exit returns. A program on the cgroup tree returns 1,
// which allows the connect, the send, the socket or the packet; a process program
// returns 0, which the kernel ignores on a raw tracepoint, and so does the
// iterator.
type program struct {
	typ    ebpf.ProgramType
	attach ebpf.AttachType
	to     string // the tracepoint of a process program, the target of the iterator
	exit   int64
}

// programs are the eBPF programs of this step, by name.
var programs = map[string]program{
	"zoyya_connect4":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupInet4Connect, exit: 1},
	"zoyya_connect6":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupInet6Connect, exit: 1},
	"zoyya_sendmsg4":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupUDP4Sendmsg, exit: 1},
	"zoyya_sendmsg6":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupUDP6Sendmsg, exit: 1},
	"zoyya_sock_create":  {typ: ebpf.CGroupSock, attach: ebpf.AttachCGroupInetSockCreate, exit: 1},
	"zoyya_sock_release": {typ: ebpf.CGroupSock, attach: ebpf.AttachCgroupInetSockRelease, exit: 1},
	"zoyya_dns_out":      {typ: ebpf.CGroupSKB, attach: ebpf.AttachCGroupInetEgress, exit: 1},
	"zoyya_dns_in":       {typ: ebpf.CGroupSKB, attach: ebpf.AttachCGroupInetIngress, exit: 1},
	"zoyya_exec":         {typ: ebpf.RawTracepoint, to: "sched_process_exec", exit: 0},
	"zoyya_fork":         {typ: ebpf.RawTracepoint, to: "sched_process_fork", exit: 0},
	"zoyya_exit":         {typ: ebpf.RawTracepoint, to: "sched_process_exit", exit: 0},
	kernelUDPProgram:     {typ: ebpf.Tracing, attach: ebpf.AttachTraceIter, to: "udp", exit: 0},
}

// The programs the sensor attaches are the programs of the object.
func TestTheSensorAttachesEveryProgram(t *testing.T) {
	attached := map[string]bool{}
	for _, a := range attachments {
		if p, ok := programs[a.name]; !ok || p.attach != a.attach || p.typ != a.typ {
			t.Errorf("program %s of type %v on %v", a.name, a.typ, a.attach)
		}
		attached[a.name] = true
	}
	for _, a := range dnsAttachments {
		if p, ok := programs[a.name]; !ok || p.attach != a.attach || p.typ != a.typ {
			t.Errorf("DNS program %s of type %v on %v", a.name, a.typ, a.attach)
		}
		attached[a.name] = true
	}
	for _, tp := range tracepoints {
		if p, ok := programs[tp.name]; !ok || p.to != tp.tracepoint {
			t.Errorf("process program %s on %s", tp.name, tp.tracepoint)
		}
		attached[tp.name] = true
	}
	if p, ok := programs[kernelUDPProgram]; !ok || p.attach != ebpf.AttachTraceIter {
		t.Errorf("no iterator %s", kernelUDPProgram)
	}
	attached[kernelUDPProgram] = true
	if len(attached) != len(programs) {
		t.Errorf("the sensor attaches %v, the object has %d programs", attached, len(programs))
	}
}

func TestTheEBPFSourcesAreGPL2Only(t *testing.T) {
	entries, err := os.ReadDir(bpfDir)
	if err != nil {
		t.Fatal(err)
	}
	sources := 0
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(bpfDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "LICENSE" {
			if !strings.Contains(string(b), "GNU GENERAL PUBLIC LICENSE\n                       Version 2, June 1991") {
				t.Errorf("bpf/LICENSE is not the GPL version 2")
			}
			continue
		}
		if e.Name() == "LINKING.md" {
			if !strings.Contains(string(b), "extra\npermission") {
				t.Errorf("bpf/LINKING.md does not give the extra permission")
			}
			continue
		}
		sources++
		if first, _, _ := strings.Cut(string(b), "\n"); first != "// SPDX-License-Identifier: GPL-2.0-only" {
			t.Errorf("bpf/%s starts with %q, not the SPDX line of GPL-2.0-only", e.Name(), first)
		}
	}
	if sources == 0 {
		t.Fatal("no source in bpf/")
	}
}

var (
	programRe = regexp.MustCompile(`(?m)^SEC\("(cgroup|cgroup_skb|raw_tp|iter)/[a-z0-9_]+"\)\nint (\w+)\(`)
	returnRe  = regexp.MustCompile(`\breturn\b[^;]*;`)
)

// The source of every program has one return, and it returns the program's
// value: 1 (allow) for a program on the cgroup tree. The functions a program calls
// are inlined, so their returns are no exits; the object test below checks
// the built code.
func TestEveryEBPFProgramHasOneReturnInItsSource(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(bpfDir, "sensor.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	found := programRe.FindAllStringSubmatchIndex(src, -1)
	if len(found) != len(programs) {
		t.Fatalf("%d programs in bpf/sensor.c, want %d", len(found), len(programs))
	}
	for _, m := range found {
		name := src[m[4]:m[5]]
		p, ok := programs[name]
		if !ok {
			t.Errorf("bpf/sensor.c has a program %s this test does not know", name)
			continue
		}
		body, _, ok := strings.Cut(src[m[1]:], "\n}\n")
		if !ok {
			t.Fatalf("no end of %s", name)
		}
		returns := returnRe.FindAllString(body, -1)
		if want := fmt.Sprintf("return %d;", p.exit); len(returns) != 1 || returns[0] != want {
			t.Errorf("%s returns %q; want one %q and nothing else", name, returns, want)
		}
	}
	if !strings.Contains(src, "__always_inline inline __attribute__((always_inline))") {
		t.Error("the functions of bpf/sensor.c are not always inlined")
	}
	if strings.Contains(src, "goto") {
		t.Error("bpf/sensor.c uses goto")
	}
}

// requireObjects tells that a missing object fails the test instead of
// skipping it: the CI job that builds the objects sets it.
func requireObjects(t *testing.T) {
	t.Helper()
	if os.Getenv("ZOYYA_REQUIRE_BPF_OBJECTS") == "1" {
		t.Fatal("the eBPF object is not built: run make ebpf")
	}
	t.Skip("the eBPF object is not built here (make ebpf needs clang with the BPF target)")
}

func loadTestSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := loadSpec()
	if errors.Is(err, fs.ErrNotExist) {
		requireObjects(t)
	}
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// In the built code every program ends in "r0 = <its value>; exit", has no
// other exit, and no jump lands on the exit past that move: a program on
// the cgroup tree can only allow.
func TestEveryEBPFProgramHasOneExit(t *testing.T) {
	spec := loadTestSpec(t)
	if len(spec.Programs) != len(programs) {
		t.Fatalf("%d programs in the object, want %d", len(spec.Programs), len(programs))
	}
	for name, want := range programs {
		p := spec.Programs[name]
		if p == nil {
			t.Fatalf("no program %s", name)
		}
		if p.Type != want.typ || p.AttachType != want.attach || p.AttachTo != want.to {
			t.Errorf("%s: type %v attach %v to %q", name, p.Type, p.AttachType, p.AttachTo)
		}
		if p.License != "GPL" {
			t.Errorf("%s: licence %q", name, p.License)
		}
		for _, problem := range exitProblems(p.Instructions, want.exit) {
			t.Errorf("%s: %s", name, problem)
		}
	}
}

// exitProblems says what in insns could return anything but want: a second
// exit, an exit not right after r0 = want, a jump that lands on the exit,
// or a call to a function of the program's own (which has exits of its
// own).
func exitProblems(insns asm.Instructions, want int64) []string {
	var problems []string
	exits := 0
	var exitAt, last asm.RawInstructionOffset
	targets := map[asm.RawInstructionOffset]bool{}
	var prev, lastIns asm.Instruction
	iter := insns.Iterate()
	for iter.Next() {
		ins := *iter.Ins
		op := ins.OpCode.JumpOp()
		switch {
		case op == asm.Exit:
			exits++
			exitAt = iter.Offset
			// r0 = 1 or w0 = 1: the 32-bit move clears the upper half.
			movImm := prev.OpCode == asm.Mov.Op(asm.ImmSource) || prev.OpCode == asm.Mov.Op32(asm.ImmSource)
			if !movImm || prev.Dst != asm.R0 || prev.Constant != want {
				problems = append(problems, fmt.Sprintf("the exit at %d follows %v, not r0 = %d", iter.Offset, prev, want))
			}
		case op == asm.Call && ins.IsFunctionCall():
			problems = append(problems, fmt.Sprintf("a call of a function of its own at %d", iter.Offset))
		case op != asm.InvalidJumpOp && op != asm.Call && ins.OpCode.Class().IsJump():
			targets[iter.Offset+1+asm.RawInstructionOffset(ins.Offset)] = true
		}
		prev = ins
		last = iter.Offset
		lastIns = ins
	}
	switch {
	case exits != 1:
		problems = append(problems, fmt.Sprintf("%d exits, want 1", exits))
	case exitAt != last || lastIns.OpCode.JumpOp() != asm.Exit:
		problems = append(problems, "the exit is not the last instruction")
	case targets[exitAt]:
		problems = append(problems, "a jump lands on the exit and skips the move to r0")
	}
	return problems
}

// The check of the built code, on programs written by hand.
func TestExitProblems(t *testing.T) {
	helper := asm.FnGetCurrentPidTgid.Call()
	tests := []struct {
		name  string
		insns asm.Instructions
		ok    bool
	}{
		{"r0 = 1, exit", asm.Instructions{helper, asm.Mov.Imm(asm.R0, 1), asm.Return()}, true},
		{"w0 = 1, exit", asm.Instructions{helper, asm.Mov.Imm32(asm.R0, 1), asm.Return()}, true},
		{"a jump over a helper to r0 = 1", asm.Instructions{asm.JEq.Imm(asm.R1, 0, "allow"), helper,
			asm.Mov.Imm(asm.R0, 1).WithSymbol("allow"), asm.Return()}, true},
		{"r0 = 0, exit", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, false},
		{"r0 = 2, exit", asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()}, false},
		{"the helper's result returned", asm.Instructions{helper, asm.Return()}, false},
		{"two exits", asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return(), asm.Mov.Imm(asm.R0, 1), asm.Return()}, false},
		{"a jump onto the exit", asm.Instructions{helper, asm.JEq.Imm(asm.R0, 0, "out"), asm.Mov.Imm(asm.R0, 1),
			asm.Return().WithSymbol("out")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insns := slices.Clone(tt.insns)
			if err := resolveJumps(insns); err != nil {
				t.Fatal(err)
			}
			if got := exitProblems(insns, 1); (len(got) == 0) != tt.ok {
				t.Fatalf("problems %q, want ok %v", got, tt.ok)
			}
		})
	}
}

// resolveJumps turns the symbolic jumps of a hand-written program into
// offsets, as the instructions of a loaded object carry them.
func resolveJumps(insns asm.Instructions) error {
	at := map[string]int{}
	for i, ins := range insns {
		if sym := ins.Symbol(); sym != "" {
			at[sym] = i
		}
	}
	for i := range insns {
		ref := insns[i].Reference()
		if ref == "" || !insns[i].OpCode.Class().IsJump() || insns[i].OpCode.JumpOp() == asm.Call {
			continue
		}
		to, ok := at[ref]
		if !ok {
			return fmt.Errorf("no symbol %s", ref)
		}
		insns[i].Offset = int16(to - i - 1)
	}
	return nil
}

// mapShape is what the daemon and the programs rely on in one map.
type mapShape struct {
	typ                         ebpf.MapType
	keySize, valueSize, entries uint32
}

// maps are the maps of the object, as the daemon reads and writes them.
var maps = map[string]mapShape{
	"events":         {ebpf.RingBuf, 0, 0, 4 << 20},
	connLostMap:      {ebpf.PerCPUArray, 4, 8, 1},
	connLostTimeMap:  {ebpf.PerCPUArray, 4, 8, 1},
	procLostMap:      {ebpf.PerCPUArray, 4, 8, 1},
	sendSkippedMap:   {ebpf.PerCPUArray, 4, 8, 1},
	execMapName:      {ebpf.Hash, 16, 32, execMapSize},
	execAccountsName: {ebpf.Hash, 4, 8, 65_536},
	execMissesName:   {ebpf.PerCPUArray, 4, 8, 2},
	execShareUIDName: {ebpf.Array, 4, 4, 1},
	sockMapName:      {ebpf.LRUHash, 8, 144, sockMapSize},
	"sensor_cgroup":  {ebpf.CGroupArray, 4, 4, 1},
	kernelMarksName:  {ebpf.SkStorage, 4, 1, 0},
	unmarkedName:     {ebpf.Hash, 8, 1, unmarkedSize},
	unmarkedFullName: {ebpf.Array, 4, 4, 1},
	dnsEventsMap:     {ebpf.RingBuf, 0, 0, 1 << 20},
	dnsLostMap:       {ebpf.PerCPUArray, 4, 8, 1},
}

// The object as zoyyad loads it keeps every program and every map in the
// shape the daemon reads it, and has no variable whose section is not
// among its maps: NewCollection loads every variable, and one without its
// map stops the load.
func TestTheLoadedObjectHasItsProgramsAndMaps(t *testing.T) {
	if _, err := loadSpec(); errors.Is(err, fs.ErrNotExist) {
		requireObjects(t)
	}
	spec, err := collectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	for name := range programs {
		if spec.Programs[name] == nil {
			t.Errorf("no program %s", name)
		}
	}
	for name, want := range maps {
		m := spec.Maps[name]
		if m == nil || m.Type != want.typ || m.KeySize != want.keySize || m.ValueSize != want.valueSize || m.MaxEntries != want.entries {
			t.Errorf("map %s is %+v, want %+v", name, m, want)
		}
	}
	if len(spec.Maps) != len(maps) {
		t.Errorf("%d maps, want %d", len(spec.Maps), len(maps))
	}
	// The share the programs hold an account to is the share doctor names.
	if execShare != execMapSize/4 || execMapSize != 131_072 {
		t.Errorf("exec map %d, share %d", execMapSize, execShare)
	}
	if spec.Maps[typeOnlySection] != nil {
		t.Errorf("the map %s is still loaded", typeOnlySection)
	}
	for name, v := range spec.Variables {
		if spec.Maps[v.SectionName] == nil {
			t.Errorf("variable %s is in %s, which is not a map of the object", name, v.SectionName)
		}
	}
}
