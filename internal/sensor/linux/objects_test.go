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

// programs are the eBPF programs of this step, by name, with the hook each
// one is attached to.
var programs = map[string]ebpf.AttachType{
	"zoyya_connect4": ebpf.AttachCGroupInet4Connect,
	"zoyya_connect6": ebpf.AttachCGroupInet6Connect,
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
	sectionRe = regexp.MustCompile(`SEC\("cgroup/[a-z0-9_]+"\)`)
	returnRe  = regexp.MustCompile(`\breturn\b[^;]*;`)
)

// The source of every program has one return, and it allows. The object
// test below checks the same in the built code.
func TestEveryEBPFProgramReturnsOneInItsSource(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(bpfDir, "connect.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	progs := len(sectionRe.FindAllString(src, -1))
	if progs != len(programs) {
		t.Fatalf("%d programs in bpf/connect.c, want %d", progs, len(programs))
	}
	returns := returnRe.FindAllString(src, -1)
	if len(returns) != progs {
		t.Fatalf("%d return statements for %d programs: %q", len(returns), progs, returns)
	}
	for _, r := range returns {
		if r != "return 1;" {
			t.Errorf("%q: every program returns 1 (allow), nothing else", r)
		}
	}
	if strings.Contains(src, "goto") {
		t.Error("bpf/connect.c uses goto")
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

// In the built code every program ends in "r0 = 1; exit", has no other
// exit, and no jump lands on the exit past the "r0 = 1".
func TestEveryEBPFProgramHasOneExitThatAllows(t *testing.T) {
	spec := loadTestSpec(t)
	if len(spec.Programs) != len(programs) {
		t.Fatalf("%d programs in the object, want %d", len(spec.Programs), len(programs))
	}
	for name, attach := range programs {
		p := spec.Programs[name]
		if p == nil {
			t.Fatalf("no program %s", name)
		}
		if p.Type != ebpf.CGroupSockAddr || p.AttachType != attach {
			t.Errorf("%s: type %v attach %v", name, p.Type, p.AttachType)
		}
		if p.License != "GPL" {
			t.Errorf("%s: licence %q", name, p.License)
		}
		for _, problem := range exitProblems(p.Instructions) {
			t.Errorf("%s: %s", name, problem)
		}
	}
}

// exitProblems says what in insns could return anything but 1: a second
// exit, an exit not right after r0 = 1, a jump that lands on the exit, or a
// call to a function of the program's own (which has exits of its own).
func exitProblems(insns asm.Instructions) []string {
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
			if !movImm || prev.Dst != asm.R0 || prev.Constant != 1 {
				problems = append(problems, fmt.Sprintf("the exit at %d follows %v, not r0 = 1", iter.Offset, prev))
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
		problems = append(problems, "a jump lands on the exit and skips r0 = 1")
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
			if got := exitProblems(insns); (len(got) == 0) != tt.ok {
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

// The object as zoyyad loads it keeps both programs, the ring and the count
// of lost records, and has no
// variable whose section is not among its maps: NewCollection loads every
// variable, and one without its map stops the load.
func TestTheLoadedObjectHasNoVariableWithoutItsMap(t *testing.T) {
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
	if spec.Maps["conn"] == nil {
		t.Error("no map conn")
	}
	// lostRecords reads one uint32 key and one uint64 per CPU.
	if m := spec.Maps[lostMap]; m == nil || m.Type != ebpf.PerCPUArray || m.MaxEntries != 1 || m.KeySize != 4 || m.ValueSize != 8 {
		t.Errorf("map %s is %+v, want a per-CPU array of one uint64", lostMap, m)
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
