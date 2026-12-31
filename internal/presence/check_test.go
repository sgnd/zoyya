package presence

import (
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBus struct {
	version string
	verErr  error
	answer  Answer
	err     error
	block   bool // Check waits for ctx
	mu      sync.Mutex
	checks  []Subject
	message string
}

func (b *fakeBus) Version(context.Context) (string, error) { return b.version, b.verErr }

func (b *fakeBus) Check(ctx context.Context, s Subject, message, _ string) (Answer, error) {
	b.mu.Lock()
	b.checks = append(b.checks, s)
	b.message = message
	b.mu.Unlock()
	if b.block {
		<-ctx.Done()
		return Answer{}, ctx.Err()
	}
	return b.answer, b.err
}

// fakeProcs answers from a list: the first read, then each later one, the
// last repeated.
type fakeProcs struct {
	mu    sync.Mutex
	reads []procRead
}

type procRead struct {
	p   Proc
	err error
}

func (f *fakeProcs) Proc(int32) (Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.reads[0]
	if len(f.reads) > 1 {
		f.reads = f.reads[1:]
	}
	return r.p, r.err
}

type fakeTTY struct {
	events *[]string
	line   string
	err    error
}

func (t fakeTTY) Flush() error {
	*t.events = append(*t.events, "flush")
	return nil
}

func (t fakeTTY) ReadLine(time.Time) (string, error) {
	*t.events = append(*t.events, "read")
	return t.line, t.err
}

func (t fakeTTY) Close() error { return nil }

// boot is the fake time since boot: 1000 seconds.
const boot = 1000 * time.Second

// pts0 is the device number of /dev/pts/0.
const pts0 = 136 << 8

// rig is one Linux check with fakes, and what it saw.
type rig struct {
	l       *Linux
	bus     *fakeBus
	events  []string
	opened  []string
	prompts []Prompt
}

// newRig makes a check whose caller started at 500 s on /dev/pts/0, and
// whose terminal answers line.
func newRig(bus *fakeBus, line string, readErr error) *rig {
	r := &rig{bus: bus}
	l := &Linux{
		Procs: &fakeProcs{reads: []procRead{{p: Proc{Start: 50000, TTY: pts0}}}},
		Boot:  func() (time.Duration, error) { return boot, nil },
		OpenTTY: func(path string, nr uint64) (TTY, error) {
			r.opened = append(r.opened, path)
			return fakeTTY{events: &r.events, line: line, err: readErr}, nil
		},
	}
	if bus != nil {
		l.Bus = bus
	}
	r.l = l
	return r
}

func (r *rig) challenge() Challenge {
	return Challenge{ID: "id", Digest: "d", Command: "service stop", Text: "stop zoyyad", PID: 42, UID: 0,
		Accepted: time.Now().Add(-time.Second), Prompt: func(p Prompt) error {
			r.events = append(r.events, "prompt")
			r.prompts = append(r.prompts, p)
			return nil
		}}
}

// confirm runs the check; for the typed answer, the line the fake
// terminal gives back is the code that was shown, unless line is set.
func (r *rig) confirm(t *testing.T) (Kind, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.l.Confirm(ctx, r.challenge())
}

// echoRig is a rig whose terminal answers with the code it was shown.
func echoRig(bus *fakeBus) *rig {
	r := newRig(bus, "", nil)
	r.l.OpenTTY = func(path string, nr uint64) (TTY, error) {
		r.opened = append(r.opened, path)
		return echoTTY{r: r}, nil
	}
	return r
}

type echoTTY struct{ r *rig }

func (t echoTTY) Flush() error { t.r.events = append(t.r.events, "flush"); return nil }
func (t echoTTY) ReadLine(time.Time) (string, error) {
	t.r.events = append(t.r.events, "read")
	if len(t.r.prompts) == 0 {
		return "", errors.New("no prompt")
	}
	return " " + t.r.prompts[0].Code + " ", nil
}
func (t echoTTY) Close() error { return nil }

func TestPolkitYesConfirmsTheCallersOwnProcess(t *testing.T) {
	bus := &fakeBus{version: "126", answer: Answer{Authorized: true}}
	r := newRig(bus, "", nil)
	kind, err := r.confirm(t)
	if err != nil || kind != Polkit {
		t.Fatalf("kind %q, err %v", kind, err)
	}
	if len(bus.checks) != 1 || bus.checks[0] != (Subject{PID: 42, Start: 50000, UID: 0}) {
		t.Fatalf("checks %+v", bus.checks)
	}
	if bus.message != "stop zoyyad" || len(r.opened) != 0 {
		t.Fatalf("message %q, terminals opened %v", bus.message, r.opened)
	}
}

// polkit 125 is the first that checks root: it is asked.
func TestPolkit125IsAsked(t *testing.T) {
	bus := &fakeBus{version: "125", answer: Answer{Authorized: true}}
	r := newRig(bus, "", nil)
	if kind, err := r.confirm(t); err != nil || kind != Polkit || len(bus.checks) != 1 {
		t.Fatalf("kind %q, err %v, %d checks", kind, err, len(bus.checks))
	}
}

// Where polkit is usable it is the only check: its no, no agent of polkit
// for the caller, a failed call or an answer that cannot be read is a
// refusal, written as polkit's, and no typed code is asked.
func TestWherePolkitIsUsableThereIsNoTypedCode(t *testing.T) {
	for name, c := range map[string]struct {
		bus  *fakeBus
		want error
	}{
		"polkit says no":          {&fakeBus{version: "126", answer: Answer{}}, ErrRefused},
		"no agent of polkit":      {&fakeBus{version: "126", answer: Answer{Challenge: true}}, ErrNoCheck},
		"polkit fails the call":   {&fakeBus{version: "126", err: errors.New("busctl failed")}, ErrNoCheck},
		"polkit answers nonsense": {&fakeBus{version: "127", err: errors.New("polkit's answer cannot be read")}, ErrNoCheck},
	} {
		t.Run(name, func(t *testing.T) {
			r := echoRig(c.bus)
			kind, err := r.confirm(t)
			if !errors.Is(err, c.want) || kind != Polkit {
				t.Fatalf("kind %q, err %v; want polkit, %v", kind, err, c.want)
			}
			if len(r.opened) != 0 || len(r.prompts) != 0 {
				t.Fatal("the typed code was asked where polkit is usable")
			}
		})
	}
}

// When polkit cannot be used, or no agent of polkit answers, the typed code
// on the caller's terminal is asked; the input typed before is dropped
// first, and the code is shown only after.
func TestTheTypedCodeIsAskedWhenPolkitCannotAnswer(t *testing.T) {
	for name, bus := range map[string]*fakeBus{
		"no polkit":                  nil,
		"polkit 124":                 {version: "124", answer: Answer{Authorized: true}},
		"polkit 124.9":               {version: "124.9", answer: Answer{Authorized: true}},
		"polkit 0.105":               {version: "0.105", answer: Answer{Authorized: true}},
		"polkit does not answer":     {verErr: errors.New("no bus")},
		"polkit does not know us":    {version: "126", err: ErrActionUnknown},
		"the action file is missing": {version: "126", answer: Answer{Authorized: true}},
	} {
		t.Run(name, func(t *testing.T) {
			r := echoRig(bus)
			if name == "the action file is missing" {
				r.l.HasAction = func() bool { return false }
			}
			kind, err := r.confirm(t)
			if err != nil || kind != Terminal {
				t.Fatalf("kind %q, err %v", kind, err)
			}
			if strings.Join(r.events, ",") != "flush,prompt,read" || len(r.opened) != 1 || r.opened[0] != "/dev/pts/0" {
				t.Fatalf("events %v, opened %v", r.events, r.opened)
			}
			if bus != nil && (polkitVersion(bus.version) < MinPolkit || name == "the action file is missing") && len(bus.checks) != 0 {
				t.Fatal("polkit was asked where it cannot be used")
			}
		})
	}
}

func TestTheTypedCodeRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		line string
		err  error
		want error
	}{
		"another code":       {"zzzzzz", nil, ErrRefused},
		"an empty line":      {"", nil, ErrRefused},
		"no answer in time":  {"", ErrDeadline, ErrNoAnswer},
		"the terminal shuts": {"", errors.New("EOF"), ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(nil, c.line, c.err)
			kind, err := r.confirm(t)
			if !errors.Is(err, c.want) || kind != Terminal {
				t.Fatalf("kind %q, err %v; want terminal, %v", kind, err, c.want)
			}
		})
	}
}

func TestNoTypedCodeWithoutATerminalOrAPrompt(t *testing.T) {
	for name, set := range map[string]func(*rig, *Challenge){
		"no terminal": func(r *rig, _ *Challenge) { r.l.Procs = &fakeProcs{reads: []procRead{{p: Proc{Start: 50000}}}} },
		"a serial line": func(r *rig, _ *Challenge) {
			r.l.Procs = &fakeProcs{reads: []procRead{{p: Proc{Start: 50000, TTY: 4<<8 | 64}}}}
		},
		"a caller with no prompt": func(_ *rig, c *Challenge) { c.Prompt = nil },
		"no terminal reader":      func(r *rig, _ *Challenge) { r.l.OpenTTY = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(nil, "", nil)
			c := r.challenge()
			set(r, &c)
			kind, err := r.l.Confirm(context.Background(), c)
			if !errors.Is(err, ErrNoCheck) || kind != None || !strings.Contains(err.Error(), "polkit is not on this system") {
				t.Fatalf("kind %q, err %v", kind, err)
			}
			if name == "no terminal" && !strings.Contains(err.Error(), "has no terminal") {
				t.Fatalf("err %v; want it to say the caller has no terminal", err)
			}
			if len(r.opened) != 0 || len(r.prompts) != 0 {
				t.Fatal("a terminal was opened or a code shown")
			}
		})
	}
}

// The caller must be the process that connected, through the whole check.
func TestTheCallerMustStayTheSameProcess(t *testing.T) {
	gone := procRead{err: errors.New("no such process")}
	same := procRead{p: Proc{Start: 50000, TTY: pts0}}
	cases := map[string]struct {
		bus   *fakeBus
		reads []procRead
	}{
		"gone before the check":       {&fakeBus{version: "126", answer: Answer{Authorized: true}}, []procRead{gone}},
		"its id reused after connect": {&fakeBus{version: "126", answer: Answer{Authorized: true}}, []procRead{{p: Proc{Start: 99950, TTY: pts0}}}},
		"gone after polkit's yes":     {&fakeBus{version: "126", answer: Answer{Authorized: true}}, []procRead{same, gone}},
		"replaced after polkit's yes": {&fakeBus{version: "126", answer: Answer{Authorized: true}}, []procRead{same, {p: Proc{Start: 60000}}}},
		"gone after the typed code":   {nil, []procRead{same, gone}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := echoRig(c.bus)
			r.l.Procs = &fakeProcs{reads: c.reads}
			if _, err := r.confirm(t); !errors.Is(err, ErrCallerGone) {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestPolkitThatDoesNotAnswerInTimeIsNoAnswer(t *testing.T) {
	r := newRig(&fakeBus{version: "126", block: true}, "", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if kind, err := r.l.Confirm(ctx, r.challenge()); !errors.Is(err, ErrNoAnswer) || kind != Polkit {
		t.Fatalf("kind %q, err %v", kind, err)
	}
	if len(r.opened) != 0 {
		t.Fatal("a timeout fell back to the typed code")
	}
}

func TestOnePersonCheckAtATime(t *testing.T) {
	bus := &fakeBus{version: "126", block: true}
	r := newRig(bus, "", nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.l.Confirm(ctx, r.challenge())
	}()
	for deadline := time.Now().Add(5 * time.Second); ; {
		bus.mu.Lock()
		n := len(bus.checks)
		bus.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("the first check never reached polkit")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := r.l.Confirm(context.Background(), r.challenge()); !errors.Is(err, ErrNoCheck) {
		t.Fatalf("a second check at once: err %v", err)
	}
	cancel()
	<-done
}

func TestDescribeSaysWhatTheCheckStops(t *testing.T) {
	cases := map[string]struct {
		l    *Linux
		kind Kind
	}{
		"polkit 126":  {&Linux{Bus: &fakeBus{version: "126"}, OpenTTY: openNothing}, Polkit},
		"polkit 124":  {&Linux{Bus: &fakeBus{version: "124"}, OpenTTY: openNothing}, Terminal},
		"no polkit":   {&Linux{OpenTTY: openNothing}, Terminal},
		"nothing":     {&Linux{}, None},
		"bus is down": {&Linux{Bus: &fakeBus{verErr: errors.New("x")}, OpenTTY: openNothing}, Terminal},
		"no action":   {&Linux{Bus: &fakeBus{version: "126"}, OpenTTY: openNothing, HasAction: func() bool { return false }}, Terminal},
		"action":      {&Linux{Bus: &fakeBus{version: "126"}, OpenTTY: openNothing, HasAction: func() bool { return true }}, Polkit},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			i := c.l.Describe(context.Background())
			if i.Kind != c.kind || i.Stops == "" || i.CannotStop == "" {
				t.Fatalf("info %+v", i)
			}
			if c.kind != Polkit && i.Problem == "" {
				t.Fatalf("info %+v: a weaker check names why", i)
			}
			if c.kind == Polkit && (!strings.Contains(i.Stops, "no typed code is asked") || strings.Contains(i.CannotStop, "terminal")) {
				t.Fatalf("info %+v: where polkit is usable it is the only check, and status must say so", i)
			}
		})
	}
}

func openNothing(string, uint64) (TTY, error) { return nil, errors.New("not here") }

func TestParseStat(t *testing.T) {
	line := "4242 (a (weird) name) S 1 4242 4242 34816 4242 4194560 1 2 3 4 5 6 7 8 20 0 1 0 123456 1000 10 18446744073709551615"
	p, err := parseStat(line)
	if err != nil || p.TTY != 34816 || p.Start != 123456 {
		t.Fatalf("proc %+v, err %v", p, err)
	}
	if p, err := parseStat("1 (x) S 0 1 1 -1 1 0 0 0 0 0 0 0 0 0 20 0 1 0 7 0 0"); err != nil || p.TTY != 0 {
		t.Fatalf("a negative terminal: %+v, %v", p, err)
	}
	for _, bad := range []string{"", "1 x S", "1 (x) S 1 2", "1 (x) S 1 2 3 nope 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21"} {
		if _, err := parseStat(bad); err == nil {
			t.Errorf("%q read as a stat line", bad)
		}
	}
}

func TestTTYPath(t *testing.T) {
	for nr, want := range map[uint64]string{
		136 << 8:          "/dev/pts/0",
		136<<8 | 7:        "/dev/pts/7",
		136<<8 | 1<<12<<8: "/dev/pts/256",
		136<<8 | 4096<<12: "/dev/pts/4096",
		137 << 8:          "", // not a pseudo-terminal of devpts
		4<<8 | 1:          "/dev/tty1",
		4<<8 | 63:         "/dev/tty63",
		4<<8 | 64:         "", // ttyS0, a serial line
		4 << 8:            "", // tty0, the current console
		5<<8 | 1:          "", // /dev/console
		0:                 "",
	} {
		got, ok := ttyPath(nr)
		if got != want || ok != (want != "") {
			t.Errorf("ttyPath(%#x) = %q, %v; want %q", nr, got, ok, want)
		}
	}
}

func TestStartedBy(t *testing.T) {
	now := 1000 * time.Second
	if !startedBy(Proc{Start: 99900}, now, time.Second) {
		t.Error("a process that started 1 s before the moment is refused")
	}
	if !startedBy(Proc{Start: 99901}, now, time.Second) {
		t.Error("a tick of rounding is refused")
	}
	if startedBy(Proc{Start: 99950}, now, time.Second) {
		t.Error("a process that started after the moment passes")
	}
}

func TestNewCodeIsSixPlainLetters(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		c, err := newCode()
		if err != nil || len(c) != 6 || strings.Trim(c, codeLetters) != "" {
			t.Fatalf("code %q, err %v", c, err)
		}
		seen[c] = true
	}
	if len(seen) < 95 {
		t.Fatalf("%d codes of 100 differ", len(seen))
	}
}

func TestPlainText(t *testing.T) {
	if got := plainText("a\nb\x1b[31mc\u2028"); got != "a?b?[31mc?" {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("é", MaxText) // 2 bytes each
	got := plainText(long)
	kept, marked := strings.CutSuffix(got, cutMark)
	if len(got) > MaxText || !marked || !strings.HasPrefix(long, kept) || kept == "" {
		t.Fatalf("cut to %d bytes, marked %v, a whole character: %v", len(got), marked, strings.HasPrefix(long, kept))
	}
	// A text that just fits is shown as it is.
	if fits := strings.Repeat("a", MaxText); plainText(fits) != fits {
		t.Fatal("a text that fits was cut")
	}
}

// The action file asks an admin's password every time, in every session,
// and parses as XML.
func TestPolicyIsAuthAdminWithoutKeep(t *testing.T) {
	p := Policy()
	var doc struct {
		Actions []struct {
			ID       string `xml:"id,attr"`
			Defaults struct {
				Any      string `xml:"allow_any"`
				Inactive string `xml:"allow_inactive"`
				Active   string `xml:"allow_active"`
			} `xml:"defaults"`
		} `xml:"action"`
	}
	if err := xml.Unmarshal([]byte(p), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Actions) != 1 || doc.Actions[0].ID != ActionID {
		t.Fatalf("actions %+v", doc.Actions)
	}
	d := doc.Actions[0].Defaults
	if d.Any != "auth_admin" || d.Inactive != "auth_admin" || d.Active != "auth_admin" {
		t.Fatalf("defaults %+v", d)
	}
	if strings.Contains(p, "_keep") || strings.Contains(p, ">yes<") {
		t.Fatal("the action keeps an answer or grants without a password")
	}
}

// packagedPolicyFile is the action file the packages ship, made from Policy.
const packagedPolicyFile = "../../packaging/" + PolicyFile

var update = flag.Bool("update", false, "write the packaged action file from Policy")

// The packages ship the action file Policy makes. `go test
// ./internal/presence -run TestPackagedPolicyIsThePolicy -update` writes it
// again after a change.
func TestPackagedPolicyIsThePolicy(t *testing.T) {
	if *update {
		if err := os.WriteFile(packagedPolicyFile, []byte(Policy()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(packagedPolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != Policy() {
		t.Fatalf("%s is not the file Policy makes; run this test with -update", packagedPolicyFile)
	}
}
