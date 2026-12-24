package linux

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/asm"
)

// The check below follows every path of a program's built code and works
// out what r0 can hold at its exit, the way the kernel's verifier tracks
// values, in a much smaller model: a register or a stack slot holds a set
// of known constants, a pointer into the stack at a known offset, or an
// unknown value. Paths join by union, a branch's condition is not used, and
// a helper call makes r0 to r5 unknown and drops every stack slot it may
// write. Anything the model does not know becomes unknown, so the check
// can only fail where it is unsure, never pass.

// valKind is what the model knows of a value.
type valKind uint8

const (
	valUnknown  valKind = iota // anything, but not a pointer into the stack
	valConsts                  // one of consts
	valStack                   // the frame pointer plus off
	valAnyStack                // a pointer into the stack at an offset not known
)

type absVal struct {
	kind   valKind
	consts []int64 // valConsts: sorted, at most maxConsts
	off    int64   // valStack
}

const maxConsts = 8

func constVal(c ...int64) absVal {
	s := slices.Clone(c)
	slices.Sort(s)
	return absVal{kind: valConsts, consts: slices.Compact(s)}
}

func (v absVal) equal(w absVal) bool {
	return v.kind == w.kind && v.off == w.off && slices.Equal(v.consts, w.consts)
}

func join(v, w absVal) absVal {
	switch {
	case v.equal(w):
		return v
	case v.kind == valConsts && w.kind == valConsts:
		u := constVal(append(slices.Clone(v.consts), w.consts...)...)
		if len(u.consts) > maxConsts {
			return absVal{}
		}
		return u
	case v.kind == valStack || v.kind == valAnyStack || w.kind == valStack || w.kind == valAnyStack:
		return absVal{kind: valAnyStack}
	}
	return absVal{}
}

// slot is a value spilled to the stack, size bytes at its offset.
type slot struct {
	size int64
	val  absVal
}

type absState struct {
	regs  [11]absVal
	slots map[int64]slot // by offset from the frame pointer
}

func (s absState) clone() absState {
	c := absState{regs: s.regs, slots: make(map[int64]slot, len(s.slots))}
	for k, v := range s.slots {
		c.slots[k] = v
	}
	return c
}

// joinState joins o into s and tells whether s changed.
func (s *absState) joinState(o absState) bool {
	changed := false
	for i := range s.regs {
		if j := join(s.regs[i], o.regs[i]); !j.equal(s.regs[i]) {
			s.regs[i], changed = j, true
		}
	}
	for k, a := range s.slots {
		b, ok := o.slots[k]
		if !ok || b.size != a.size {
			delete(s.slots, k)
			changed = true
			continue
		}
		if j := join(a.val, b.val); !j.equal(a.val) {
			s.slots[k], changed = slot{a.size, j}, true
		}
	}
	return changed
}

// drop forgets every slot that overlaps [from, to).
func (s *absState) drop(from, to int64) {
	for k, v := range s.slots {
		if k < to && k+v.size > from {
			delete(s.slots, k)
		}
	}
}

func truncate32(v absVal) absVal {
	if v.kind != valConsts {
		return absVal{}
	}
	out := make([]int64, len(v.consts))
	for i, c := range v.consts {
		out[i] = int64(uint32(c))
	}
	return constVal(out...)
}

// alu works out dst = dst op src for constants and for a stack pointer
// moved by a constant.
func alu(op asm.ALUOp, dst, src absVal, is32 bool) absVal {
	var out absVal
	switch {
	case op == asm.Mov:
		out = src
	case (op == asm.Add || op == asm.Sub) && dst.kind == valStack && src.kind == valConsts && len(src.consts) == 1:
		d := src.consts[0]
		if op == asm.Sub {
			d = -d
		}
		return absVal{kind: valStack, off: dst.off + d}
	case dst.kind == valStack || dst.kind == valAnyStack:
		return absVal{kind: valAnyStack}
	case dst.kind == valConsts && src.kind == valConsts && len(dst.consts)*len(src.consts) <= maxConsts:
		var cs []int64
		for _, a := range dst.consts {
			for _, b := range src.consts {
				switch op {
				case asm.Add:
					cs = append(cs, a+b)
				case asm.Sub:
					cs = append(cs, a-b)
				case asm.And:
					cs = append(cs, a&b)
				case asm.Or:
					cs = append(cs, a|b)
				case asm.Xor:
					cs = append(cs, a^b)
				default:
					return absVal{}
				}
			}
		}
		out = constVal(cs...)
	default:
		return absVal{}
	}
	if is32 {
		return truncate32(out)
	}
	return out
}

// exitValues returns what r0 can hold at each exit of insns, by the raw
// offset of the exit, or an error for code the model does not follow.
func exitValues(insns asm.Instructions) (map[asm.RawInstructionOffset]absVal, error) {
	var (
		list  []asm.Instruction
		raw   []asm.RawInstructionOffset
		index = map[asm.RawInstructionOffset]int{}
	)
	iter := insns.Iterate()
	for iter.Next() {
		index[iter.Offset] = len(list)
		list = append(list, *iter.Ins)
		raw = append(raw, iter.Offset)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no instructions")
	}
	states := make([]*absState, len(list))
	entry := absState{slots: map[int64]slot{}}
	entry.regs[asm.RFP] = absVal{kind: valStack}
	states[0] = &entry
	work := []int{0}
	exits := map[asm.RawInstructionOffset]absVal{}
	flow := func(to int, s absState) {
		if states[to] == nil {
			c := s.clone()
			states[to] = &c
			work = append(work, to)
		} else if states[to].joinState(s) {
			work = append(work, to)
		}
	}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		ins := list[i]
		s := states[i].clone()
		op := ins.OpCode
		next := i + 1
		jumpTo := -1
		switch class := op.Class(); {
		case class.IsALU():
			src := constVal(ins.Constant)
			if op.Source() == asm.RegSource {
				src = s.regs[ins.Src]
			}
			s.regs[ins.Dst] = alu(op.ALUOp(), s.regs[ins.Dst], src, class == asm.ALUClass)
		case class == asm.LdClass:
			if op.Mode() == asm.ImmMode && op.Size() == asm.DWord && ins.Src == 0 && ins.Reference() == "" {
				s.regs[ins.Dst] = constVal(ins.Constant)
			} else {
				s.regs[ins.Dst] = absVal{}
			}
		case class == asm.LdXClass:
			v := absVal{}
			if p := s.regs[ins.Src]; p.kind == valStack && op.Mode() == asm.MemMode {
				at := p.off + int64(ins.Offset)
				if sl, ok := s.slots[at]; ok && sl.size == int64(op.Size().Sizeof()) {
					v = sl.val
					if sl.size < 8 && v.kind != valConsts {
						v = absVal{}
					}
				}
			}
			s.regs[ins.Dst] = v
		case class == asm.StClass || class == asm.StXClass:
			v := constVal(ins.Constant)
			if class == asm.StXClass {
				v = s.regs[ins.Src]
			}
			if op.Mode() != asm.MemMode {
				v = absVal{}
			}
			switch p := s.regs[ins.Dst]; p.kind {
			case valStack:
				at, size := p.off+int64(ins.Offset), int64(op.Size().Sizeof())
				s.drop(at, at+size)
				if op.Mode() == asm.MemMode {
					if size < 8 && v.kind != valConsts {
						v = absVal{}
					}
					s.slots[at] = slot{size, v}
				}
			case valAnyStack:
				s.slots = map[int64]slot{}
			}
		case class.IsJump():
			switch jop := op.JumpOp(); jop {
			case asm.Exit:
				exits[raw[i]] = s.regs[asm.R0]
				continue
			case asm.Call:
				if ins.IsFunctionCall() {
					return nil, fmt.Errorf("a call of a function of its own at %d", raw[i])
				}
				// A helper may write through any stack pointer it gets,
				// up to the size in the next argument when that is known,
				// else to the top of the frame.
				for r := asm.R1; r <= asm.R5; r++ {
					switch p := s.regs[r]; p.kind {
					case valStack:
						to := int64(0) // the top of the frame
						if r < asm.R5 {
							if n := s.regs[r+1]; n.kind == valConsts && len(n.consts) == 1 && n.consts[0] > 0 && p.off+n.consts[0] < 0 {
								to = p.off + n.consts[0]
							}
						}
						s.drop(p.off, to)
					case valAnyStack:
						s.slots = map[int64]slot{}
					}
				}
				for r := asm.R0; r <= asm.R5; r++ {
					s.regs[r] = absVal{}
				}
			default:
				target := raw[i] + 1 + asm.RawInstructionOffset(ins.Offset)
				t, ok := index[target]
				if !ok {
					return nil, fmt.Errorf("a jump at %d to %d, which starts no instruction", raw[i], target)
				}
				jumpTo = t
				if jop == asm.Ja {
					next = -1
				}
			}
		default:
			return nil, fmt.Errorf("an instruction of class %v at %d the check does not follow", class, raw[i])
		}
		if jumpTo >= 0 {
			flow(jumpTo, s)
		}
		if next >= 0 {
			if next >= len(list) {
				return nil, fmt.Errorf("the code runs past its end at %d", raw[i])
			}
			flow(next, s)
		}
	}
	return exits, nil
}

// verdictProblems says why insns could return anything but 0 or 1: more
// than one exit it can reach, or an exit where r0 may hold another value.
func verdictProblems(insns asm.Instructions) []string {
	exits, err := exitValues(insns)
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	if len(exits) != 1 {
		problems = append(problems, fmt.Sprintf("%d reachable exits, want 1", len(exits)))
	}
	for at, v := range exits {
		if v.kind != valConsts || len(v.consts) == 0 || slices.ContainsFunc(v.consts, func(c int64) bool { return c != 0 && c != 1 }) {
			problems = append(problems, fmt.Sprintf("r0 at the exit at %d may be %+v, not only 0 or 1", at, v))
		}
	}
	return problems
}
