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
// what its one exit returns. A socket program and the DNS ingress program
// return 1, which allows the socket or the packet; a process program
// returns 0, which the kernel ignores on a raw tracepoint, and so does the
// iterator. A connect or send program returns the verdict of the fail map
// and the standing deny map, and the egress program that of the standing
// deny map for ICMP (verdict): 0 or 1.
type program struct {
	typ     ebpf.ProgramType
	attach  ebpf.AttachType
	to      string // the tracepoint of a process program, the target of the iterator
	exit    int64
	verdict bool // the exit returns fail_verdict's value: 0 or 1 on every path (verdictProblems)
}

// programs are the eBPF programs of this step, by name.
var programs = map[string]program{
	"zoyya_connect4":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupInet4Connect, exit: 1, verdict: true},
	"zoyya_connect6":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupInet6Connect, exit: 1, verdict: true},
	"zoyya_sendmsg4":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupUDP4Sendmsg, exit: 1, verdict: true},
	"zoyya_sendmsg6":     {typ: ebpf.CGroupSockAddr, attach: ebpf.AttachCGroupUDP6Sendmsg, exit: 1, verdict: true},
	"zoyya_sock_create":  {typ: ebpf.CGroupSock, attach: ebpf.AttachCGroupInetSockCreate, exit: 1},
	"zoyya_sock_release": {typ: ebpf.CGroupSock, attach: ebpf.AttachCgroupInetSockRelease, exit: 1},
	"zoyya_dns_out":      {typ: ebpf.CGroupSKB, attach: ebpf.AttachCGroupInetEgress, exit: 1, verdict: true},
	"zoyya_dns_in":       {typ: ebpf.CGroupSKB, attach: ebpf.AttachCGroupInetIngress, exit: 1},
	"zoyya_exec":         {typ: ebpf.RawTracepoint, to: "sched_process_exec", exit: 0},
	"zoyya_fork":         {typ: ebpf.RawTracepoint, to: "sched_process_fork", exit: 0},
	"zoyya_exit":         {typ: ebpf.RawTracepoint, to: "sched_process_exit", exit: 0},
	kernelUDPProgram:     {typ: ebpf.Tracing, attach: ebpf.AttachTraceIter, to: "udp", exit: 0},
	resolverProgram:      {typ: ebpf.Tracing, attach: ebpf.AttachTraceFEntry, to: resolverHook, exit: 0},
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
	if p, ok := programs[resolverProgram]; !ok || p.attach != ebpf.AttachTraceFEntry {
		t.Errorf("no resolver program %s", resolverProgram)
	}
	attached[resolverProgram] = true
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
	programRe = regexp.MustCompile(`(?m)^SEC\("(cgroup|cgroup_skb|raw_tp|iter|fentry)/[a-z0-9_]+"\)\nint (\w+)\(`)
	returnRe  = regexp.MustCompile(`\breturn\b[^;]*;`)
)

// The source of every program has one return, and it returns the program's
// value: 1 (allow) for a socket program and the DNS ingress program, for
// a connect or send program the verdict of the fail map, taken once at its
// start and turned to 0 only by the standing deny map, and for the egress
// program the standing deny map's verdict for ICMP. The
// functions a program calls are inlined, so their returns are no exits; the
// object test below checks the built code.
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
		want := fmt.Sprintf("return %d;", p.exit)
		if p.verdict {
			want = "return verdict;"
			// A connect or send program takes the fail map's verdict, and
			// sets it to 0 only behind the standing deny map's check; the
			// egress program takes the standing deny map's verdict for ICMP.
			from, more := "int verdict = fail_verdict(", 1
			if name == "zoyya_dns_out" {
				from, more = "int verdict = icmp_verdict(skb);", 0
			}
			n := strings.Count(body, "verdict = ")
			guarded := strings.Count(body, "_denies(ctx))\n\t\tverdict = 0;")
			if n != 1+more || guarded != more || !strings.Contains(body, from) {
				t.Errorf("%s: verdict is set %d time(s), %d behind the standing check; want %q, then %d behind it", name, n, guarded, from, more)
			}
		}
		if len(returns) != 1 || returns[0] != want {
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
// other exit, and no jump lands on the exit past that move: a socket or DNS
// program can only allow. A connect or send program ends in a move to r0
// of its verdict, which may come from a register or a stack slot; every path
// must leave 0 or 1 there (verdictProblems). When it is 0 is pinned in the
// source (TestOnlyFailClosedDenies) and run in the privileged tests.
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
		for _, problem := range exitProblems(p.Instructions, want.exit, want.verdict) {
			t.Errorf("%s: %s", name, problem)
		}
		if want.verdict {
			for _, problem := range verdictProblems(p.Instructions) {
				t.Errorf("%s: %s", name, problem)
			}
		}
	}
}

// exitProblems says what in insns could return anything but want: a second
// exit, an exit not right after r0 = want, a jump that lands on the exit,
// or a call to a function of the program's own (which has exits of its
// own). With verdict, the exit may follow any instruction and a jump may
// land on it: verdictProblems then checks what r0 holds on every path.
func exitProblems(insns asm.Instructions, want int64, verdict bool) []string {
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
			switch {
			case verdict:
			case !movImm || prev.Dst != asm.R0 || prev.Constant != want:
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
	case targets[exitAt] && !verdict:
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
		{"r0 = r6, exit", asm.Instructions{helper, asm.Mov.Reg(asm.R0, asm.R6), asm.Return()}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insns := slices.Clone(tt.insns)
			if err := resolveJumps(insns); err != nil {
				t.Fatal(err)
			}
			if got := exitProblems(insns, 1, false); (len(got) == 0) != tt.ok {
				t.Fatalf("problems %q, want ok %v", got, tt.ok)
			}
		})
	}
}

// The check of every path, on programs written by hand: r0 must be 0 or 1
// at the one exit it can reach, whether it comes straight from a move, from
// a register, or from a stack slot across a helper call.
func TestVerdictProblems(t *testing.T) {
	helper := asm.FnGetCurrentPidTgid.Call()
	ktime := asm.FnKtimeGetNs.Call()
	tests := []struct {
		name  string
		insns asm.Instructions
		ok    bool
	}{
		{"r0 = 1, exit", asm.Instructions{helper, asm.Mov.Imm(asm.R0, 1), asm.Return()}, true},
		{"0 or 1 by a branch, kept in r6 across a call", asm.Instructions{
			ktime, asm.Mov.Imm32(asm.R6, 1), asm.JEq.Imm(asm.R0, 0, "keep"), asm.Mov.Imm32(asm.R6, 0),
			helper.WithSymbol("keep"), asm.Mov.Reg32(asm.R0, asm.R6), asm.Return()}, true},
		{"0 or 1 spilled to the stack across a call", asm.Instructions{
			ktime, asm.Mov.Imm32(asm.R2, 1), asm.JEq.Imm(asm.R0, 0, "spill"), asm.Mov.Imm32(asm.R2, 0),
			asm.StoreMem(asm.RFP, -216, asm.R2, asm.Word).WithSymbol("spill"), helper,
			asm.LoadMem(asm.R0, asm.RFP, -216, asm.Word), asm.Return()}, true},
		{"0 on every path: still 0 or 1", asm.Instructions{helper, asm.Mov.Imm(asm.R0, 0), asm.Return()}, true},
		{"the helper's result returned", asm.Instructions{helper, asm.Return()}, false},
		{"r0 = 2 on one path", asm.Instructions{ktime, asm.Mov.Imm32(asm.R6, 1), asm.JEq.Imm(asm.R0, 0, "out"),
			asm.Mov.Imm32(asm.R6, 2), asm.Mov.Reg(asm.R0, asm.R6).WithSymbol("out"), asm.Return()}, false},
		{"a slot a helper wrote through a stack pointer", asm.Instructions{
			asm.Mov.Imm32(asm.R2, 1), asm.StoreMem(asm.RFP, -16, asm.R2, asm.Word),
			asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -16), asm.Mov.Imm(asm.R2, 16),
			asm.FnGetCurrentComm.Call(), asm.LoadMem(asm.R0, asm.RFP, -16, asm.Word), asm.Return()}, false},
		{"a slot loaded at another size", asm.Instructions{
			asm.Mov.Imm32(asm.R2, 1), asm.StoreMem(asm.RFP, -16, asm.R2, asm.Word),
			asm.LoadMem(asm.R0, asm.RFP, -16, asm.DWord), asm.Return()}, false},
		{"two exits it can reach", asm.Instructions{ktime, asm.JEq.Imm(asm.R0, 0, "other"), asm.Mov.Imm(asm.R0, 1), asm.Return(),
			asm.Mov.Imm(asm.R0, 1).WithSymbol("other"), asm.Return()}, false},
		{"a value loaded from a map", asm.Instructions{helper, asm.LoadMem(asm.R0, asm.R0, 0, asm.Word), asm.Return()}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insns := slices.Clone(tt.insns)
			if err := resolveJumps(insns); err != nil {
				t.Fatal(err)
			}
			if got := verdictProblems(insns); (len(got) == 0) != tt.ok {
				t.Fatalf("problems %q, want ok %v", got, tt.ok)
			}
		})
	}
}

// The fail map denies only on FAIL_CLOSED, and only once the heartbeat was
// written and is older than FAIL_AFTER, and never a destination of the
// fail allow list; FAIL_OPEN is 0, the value of an entry nobody wrote, and
// an allow list of 0 lets nothing pass. The Go side agrees on the numbers,
// and only beatState makes a fail state.
func TestOnlyFailClosedDenies(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(bpfDir, "sensor.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{
		"#define FAIL_OPEN 0\n",
		"#define FAIL_CLOSED 1\n",
		fmt.Sprintf("#define FAIL_ALLOW_LOCALHOST %d ", allowLocalhost),
		fmt.Sprintf("#define FAIL_ALLOW_DNS %d ", allowDNS),
		fmt.Sprintf("#define FAIL_AFTER %dULL\n", failAfter.Nanoseconds()),
		fmt.Sprintf("#define FAIL_DNS_KEYS %d\n", maxFailResolvers),
	} {
		if !strings.Contains(src, want) {
			t.Errorf("bpf/sensor.c lacks %q", want)
		}
	}
	_, body, ok := strings.Cut(src, "static __always_inline int fail_verdict(struct bpf_sock_addr *ctx, int v6)\n{\n")
	if !ok {
		t.Fatal("bpf/sensor.c has no fail_verdict")
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	for _, want := range []string{
		"int verdict = 1;",
		"if (f && f->action == FAIL_CLOSED) {",
		"if (beat != 0 && now > beat && now - beat > FAIL_AFTER && !fail_allowed(ctx, v6, f))\n\t\t\tverdict = 0;",
		"return verdict;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("fail_verdict lacks %q", want)
		}
	}
	if n := strings.Count(body, "verdict = "); n != 2 {
		t.Errorf("fail_verdict sets its verdict %d times, want 2: to 1, then to 0 behind the checks", n)
	}
	_, allowed, ok := strings.Cut(src, "static __always_inline int fail_allowed(struct bpf_sock_addr *ctx, int v6, struct fail_state *f)\n{\n")
	if !ok {
		t.Fatal("bpf/sensor.c has no fail_allowed")
	}
	allowed, _, _ = strings.Cut(allowed, "\n}\n")
	for _, want := range []string{
		"int loopback, ok = 0;",
		"if (loopback && (f->allow & FAIL_ALLOW_LOCALHOST))\n\t\tok = 1;",
		"if (!ok && (f->allow & FAIL_ALLOW_DNS) && host_port(ctx->user_port) == 53) {",
		"ok = bpf_map_lookup_elem(&fail_dns, &k) != 0;",
	} {
		if !strings.Contains(allowed, want) {
			t.Errorf("fail_allowed lacks %q", want)
		}
	}
	for _, prog := range []string{"connect4", "sendmsg4"} {
		if !strings.Contains(src, "int zoyya_"+prog+"(struct bpf_sock_addr *ctx)\n{\n") ||
			!strings.Contains(strings.SplitN(strings.SplitN(src, "int zoyya_"+prog+"(", 2)[1], "\n}\n", 2)[0], "fail_verdict(ctx, 0)") {
			t.Errorf("zoyya_%s does not ask fail_verdict as IPv4", prog)
		}
	}
	for _, prog := range []string{"connect6", "sendmsg6"} {
		if !strings.Contains(strings.SplitN(strings.SplitN(src, "int zoyya_"+prog+"(", 2)[1], "\n}\n", 2)[0], "fail_verdict(ctx, 1)") {
			t.Errorf("zoyya_%s does not ask fail_verdict as IPv6", prog)
		}
	}
	if failOpen != 0 {
		t.Errorf("failOpen is %d, want 0, the value of an entry nobody wrote", failOpen)
	}
	// No code of the package makes a fail state but beatState.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		code := string(b)
		made := strings.Count(code, "failState{")
		if f == "fail.go" {
			made -= strings.Count(code, "failState{Heartbeat: now")
			made -= strings.Count(code, "type failState struct")
		}
		if strings.Contains(code, "failAction(") || made > 0 {
			t.Errorf("%s makes a fail state outside beatState", f)
		}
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
	sockBytesName:    {ebpf.LRUHash, 8, 24, sockBytesSize},
	sockDroppedName:  {ebpf.PerCPUArray, 4, 8, 1},
	udpReleasedName:  {ebpf.LRUHash, 8, 1, udpReleasedSize},
	"sensor_cgroup":  {ebpf.CGroupArray, 4, 4, 1},
	kernelMarksName:  {ebpf.SkStorage, 4, 1, 0},
	unmarkedName:     {ebpf.Hash, 8, 1, unmarkedSize},
	unmarkedFullName: {ebpf.Array, 4, 4, 1},
	dnsEventsMap:     {ebpf.RingBuf, 0, 0, 1 << 20},
	dnsLostMap:       {ebpf.PerCPUArray, 4, 8, 1},
	dnsResolversMap:  {ebpf.Hash, 20, 1, maxKernelResolvers},
	dnsFilterMap:     {ebpf.Array, 4, 4, 1},
	dnsAccountsMap:   {ebpf.Hash, 4, 32, maxDNSAccounts},
	dnsOtherMap:      {ebpf.Array, 4, 32, 1},
	dnsBigMap:        {ebpf.Hash, 4, 1, 16},
	dnsOwnersMap:     {ebpf.LPMTrie, 8, 4, maxOwnerPrefixes},
	dnsDroppedMap:    {ebpf.PerCPUArray, 4, 8, 2},
	resolverUIDsMap:  {ebpf.Hash, 4, 1, maxResolverUIDs},
	failMapName:      {ebpf.Array, 4, 16, 1},
	failDNSMapName:   {ebpf.Hash, 20, 1, maxFailResolvers},
	standing4Name:    {ebpf.LPMTrie, 8, 4 + 2*standingPortBytes, standingKeys},
	standing6Name:    {ebpf.LPMTrie, 20, 4 + 2*standingPortBytes, standingKeys},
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
