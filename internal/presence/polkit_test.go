package presence

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	out  string
	err  error
	args []string
}

func (r *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	r.args = append([]string{name}, args...)
	return []byte(r.out), r.err
}

// The call names the caller's process by id, start time and account, asks
// with user interaction and the root check, and ends busctl's options
// before the first value, so no value is read as an option.
func TestCheckArgsAreTheCallOfCheckAuthorization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got := checkArgs(ctx, Subject{PID: 42, Start: 123456, UID: 0}, "--stop zoyyad", "abc")
	want := []string{
		"--system", "--json=short", "--timeout=30", "--",
		"call", "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
		"org.freedesktop.PolicyKit1.Authority", "CheckAuthorization", "(sa{sv})sa{ss}us",
		"unix-process", "3", "pid", "u", "42", "start-time", "t", "123456", "uid", "i", "0",
		ActionID, "1", "polkit.message", "--stop zoyyad", "3", "abc",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("args\n%q\nwant\n%q", got, want)
	}
	if i := slices.Index(got, "--"); i < 0 || i > slices.Index(got, "call") {
		t.Fatal("busctl's options are not ended before the call")
	}
}

func TestParseCheck(t *testing.T) {
	for in, want := range map[string]Answer{
		`{"type":"(bba{ss})","data":[[true,false,{}]]}`:                                                   {Authorized: true},
		`{"type":"(bba{ss})","data":[[false,true,{"polkit.retains_authorization_after_challenge":"1"}]]}`: {Challenge: true},
		`{"type":"(bba{ss})","data":[[false,false,{"polkit.dismissed":"true"}]]}` + "\n":                  {},
	} {
		got, err := parseCheck([]byte(in))
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{
		``, `true`, `{"type":"b","data":[true]}`,
		`{"type":"(bba{ss})","data":[]}`,
		`{"type":"(bba{ss})","data":[[true]]}`,
		`{"type":"(bba{ss})","data":[["yes",false,{}]]}`,
		`{"type":"(bba{ss})","data":[[true,false,{}],[true,false,{}]]}`,
		`{"type":"(bb)","data":[[true,false,{}]]}`,           // another type
		`{"type":"(bba{ss})","data":[[true,false]]}`,         // two parts
		`{"type":"(bba{ss})","data":[[true,false,{},true]]}`, // four parts
	} {
		if a, err := parseCheck([]byte(bad)); err == nil {
			t.Errorf("%q read as %+v", bad, a)
		}
	}
}

func TestBusctlCheckSaysWhenTheActionIsNotKnown(t *testing.T) {
	r := &fakeRunner{err: errors.New("exit status 1: Call failed: Action " + ActionID + " is not registered")}
	_, err := Busctl{Run: r}.Check(context.Background(), Subject{PID: 1}, "m", "c")
	if !errors.Is(err, ErrActionUnknown) {
		t.Fatalf("err %v", err)
	}
	if r.args[0] != "busctl" {
		t.Fatalf("ran %q", r.args)
	}
	r = &fakeRunner{err: errors.New("exit status 1: Connection refused")}
	if _, err := (Busctl{Run: r}).Check(context.Background(), Subject{PID: 1}, "m", "c"); err == nil || errors.Is(err, ErrActionUnknown) {
		t.Fatalf("err %v", err)
	}
	r = &fakeRunner{out: `{"type":"(bba{ss})","data":[[true,false,{}]]}`}
	if a, err := (Busctl{Run: r}).Check(context.Background(), Subject{PID: 1}, "m", "c"); err != nil || !a.Authorized {
		t.Fatalf("answer %+v, err %v", a, err)
	}
}

func TestBusctlVersion(t *testing.T) {
	r := &fakeRunner{out: `{"type":"s","data":"126"}` + "\n"}
	v, err := Busctl{Run: r}.Version(context.Background())
	if err != nil || v != "126" || !strings.Contains(strings.Join(r.args, " "), "get-property org.freedesktop.PolicyKit1") {
		t.Fatalf("version %q, err %v, args %q", v, err, r.args)
	}
	for _, bad := range []string{``, `{"type":"u","data":126}`, `nope`} {
		if v, err := (Busctl{Run: &fakeRunner{out: bad}}).Version(context.Background()); err == nil {
			t.Errorf("%q read as version %q", bad, v)
		}
	}
}

func TestPolkitVersion(t *testing.T) {
	for in, want := range map[string]int{"126": 126, "125": 125, "0.105": 0, "124.1": 124, "": 0, "x": 0} {
		if got := polkitVersion(in); got != want {
			t.Errorf("polkitVersion(%q) = %d; want %d", in, got, want)
		}
	}
}
