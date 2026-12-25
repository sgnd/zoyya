package linux

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/sensor"
)

// recordingDecider answers v and keeps what it was asked.
type recordingDecider struct {
	v     sensor.Verdict
	asked []sensor.Event
}

func (d *recordingDecider) Decide(ev sensor.Event) sensor.Verdict {
	d.asked = append(d.asked, ev)
	return d.v
}

// The decider gets the flow's destination, whatever the socket's record
// says, and the program only when the join proved it: any other join is
// an unknown program whose names are not known.
func TestVerdictAsksTheDeciderWithTheFlow(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	ev := connect(2, dest4, protoTCP)
	ev.Names, ev.NamesWhole = []sensor.Name{{Host: "a.example"}}, true
	for _, tt := range []struct {
		name    string
		res     joinResult
		program string
		whole   bool
	}{
		{"proven", joinResult{Why: joinProven, Event: ev}, "/usr/bin/x", true},
		{"no socket", joinResult{Why: joinNoSocket}, "", false},
		{"other destination keeps nothing of the socket", joinResult{Why: joinOtherDest, Event: ev}, "", false},
		{"lookup failed", joinResult{Why: joinFailed}, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &recordingDecider{v: sensor.Drop}
			if v := verdictOf(d, f, tt.res, 0); v != sensor.Drop {
				t.Fatalf("verdict %v, want the decider's drop", v)
			}
			got := d.asked[0]
			if got.Program.Path != tt.program || got.NamesWhole != tt.whole {
				t.Fatalf("asked with program %q whole %v, want %q %v", got.Program.Path, got.NamesWhole, tt.program, tt.whole)
			}
			if got.IP != dest4.Addr() || got.Port != dest4.Port() || got.Protocol != protoTCP {
				t.Fatalf("asked for %v:%d/%d, want the flow's destination", got.IP, got.Port, got.Protocol)
			}
			if tt.program == "" && (len(got.Names) != 0 || got.Program.Why == sensor.WhyProven) {
				t.Fatalf("an unknown program carried %+v", got)
			}
		})
	}
}

// With no decider, past the deadline, or with no flow to decide on, the
// flow passes: the mode in force lets an undecided flow pass.
func TestVerdictPassesWhatItCannotDecide(t *testing.T) {
	f := flow{Src: local4, Dst: dest4, Proto: protoTCP}
	d := &recordingDecider{v: sensor.Drop}
	if v := verdictOf(nil, f, joinResult{Why: joinNoSocket}, 0); v != sensor.Accept {
		t.Fatalf("no decider: %v", v)
	}
	if v := verdictOf(d, f, joinResult{Why: joinNoSocket}, decisionDeadline+time.Millisecond); v != sensor.Accept || len(d.asked) != 0 {
		t.Fatalf("past the deadline: %v, asked %d", v, len(d.asked))
	}
	if v := verdictOf(d, flow{}, joinResult{Why: joinNoPacket}, 0); v != sensor.Accept || len(d.asked) != 0 {
		t.Fatalf("unreadable packet: %v, asked %d", v, len(d.asked))
	}
}

// Doctor counts the dropped flows, the late ones, and each flow whose
// program is unknown by its cause: the join's, or the proof's for a
// joined socket whose program the kernel record does not prove (C72's
// "the open file differs from the kernel record").
func TestQueueCheckCountsVerdictsAndCauses(t *testing.T) {
	var s queueStats
	ev := connect(2, dest4, protoTCP)
	ev.Program = sensor.Program{Why: sensor.WhyExeDiffers}
	s.decided(joinResult{Why: joinProven, Event: ev}, sensor.Drop, time.Millisecond, false)
	s.decided(joinResult{Why: joinProven, Event: connect(3, dest4, protoTCP)}, sensor.Accept, time.Millisecond, false)
	s.decided(joinResult{Why: joinNoSocket}, sensor.Accept, time.Second, true)
	msg := s.check().Message
	for _, want := range []string{"1 dropped", "1 past the deadline", "no socket 1", "executable differs 1", "2 proven"} {
		if !strings.Contains(msg, want) {
			t.Errorf("doctor says %q, without %q", msg, want)
		}
	}
}
