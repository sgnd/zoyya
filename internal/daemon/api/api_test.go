package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/build"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/out"
)

const goodID = "5f1c0a9e4b7d2c18e3a6f0b4d9c27e51"

func line(s string) *strings.Reader { return strings.NewReader(s + "\n") }

// codeOf is the error code of a refused request, or "" when err is nil or
// not a typed error.
func codeOf(err error) string {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func TestReadRequestReadsAGoodRequest(t *testing.T) {
	req, err := ReadRequest(line(`{"api":1,"id":"` + goodID + `","command":"rule group add","args":{"name":"x"},"dry_run":true,"approve":{"yes":true,"allow_dangerous":false},"caller":{"agent":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if req.ID != goodID || req.Command != "rule group add" || !req.DryRun || !req.Approve.Yes || !req.Caller.Agent {
		t.Fatalf("got %+v", req)
	}
	if string(req.Args) != `{"name":"x"}` {
		t.Fatalf("args = %s", req.Args)
	}
}

func TestReadRequestRefusesAnOversizedRequest(t *testing.T) {
	big := `{"api":1,"id":"` + goodID + `","command":"status","args":{"pad":"` + strings.Repeat("a", MaxRequestBytes) + `"}}`
	_, err := ReadRequest(line(big))
	if codeOf(err) != string(out.CodeUsage) || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v; want a usage error that names the size", err)
	}
}

func TestReadRequestAcceptsARequestOfExactlyTheLimit(t *testing.T) {
	head := `{"api":1,"id":"` + goodID + `","command":"status","args":{"pad":"`
	tail := `"}}`
	s := head + strings.Repeat("a", MaxRequestBytes-len(head)-len(tail)) + tail
	if len(s) != MaxRequestBytes {
		t.Fatalf("built %d bytes", len(s))
	}
	if _, err := ReadRequest(line(s)); err != nil {
		t.Fatalf("a request of exactly %d bytes: %v", MaxRequestBytes, err)
	}
}

func TestReadRequestRefusesBadRequests(t *testing.T) {
	cases := map[string]string{
		"unknown field":            `{"api":1,"id":"` + goodID + `","command":"status","admin":true}`,
		"caller claims a person":   `{"api":1,"id":"` + goodID + `","command":"status","caller":{"agent":false,"person":true}}`,
		"approve carries presence": `{"api":1,"id":"` + goodID + `","command":"status","approve":{"presence":true}}`,
		"other api":                `{"api":2,"id":"` + goodID + `","command":"status"}`,
		"no api":                   `{"id":"` + goodID + `","command":"status"}`,
		"short id":                 `{"api":1,"id":"abc","command":"status"}`,
		"upper-case id":            `{"api":1,"id":"` + strings.ToUpper(goodID) + `","command":"status"}`,
		"no command":               `{"api":1,"id":"` + goodID + `"}`,
		"command with newline":     `{"api":1,"id":"` + goodID + `","command":"status\n"}`,
		"command with escape":      `{"api":1,"id":"` + goodID + `","command":"st\u001batus"}`,
		"command double space":     `{"api":1,"id":"` + goodID + `","command":"rule  create"}`,
		"args not an object":       `{"api":1,"id":"` + goodID + `","command":"status","args":[1]}`,
		"two values":               `{"api":1,"id":"` + goodID + `","command":"status"} {}`,
		"not json":                 `status`,
		"null":                     `null`,
		"empty":                    ``,
		"too deep":                 `{"api":1,"id":"` + goodID + `","command":"status","args":{"a":` + strings.Repeat(`[`, MaxDepth) + strings.Repeat(`]`, MaxDepth) + `}}`,
		"one level too deep":       `{"api":1,"id":"` + goodID + `","command":"status","args":{"a":` + strings.Repeat(`[`, MaxDepth-1) + strings.Repeat(`]`, MaxDepth-1) + `}}`,
		"bad utf-8":                "{\"api\":1,\"id\":\"" + goodID + "\",\"command\":\"status\",\"args\":{\"a\":\"\xff\"}}",
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ReadRequest(line(s))
			if codeOf(err) != string(out.CodeUsage) {
				t.Fatalf("err = %v; want %s", err, out.CodeUsage)
			}
		})
	}
}

// A client of another socket API is told how to bring the two in line, with
// a command that is built: zoyya doctor is not, yet.
func TestAnotherAPIVersionGetsAHintThatCanBeRun(t *testing.T) {
	_, err := ReadRequest(line(`{"api":2,"id":"` + goodID + `","command":"status"}`))
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != string(out.CodeUsage) {
		t.Fatalf("err = %v; want %s", err, out.CodeUsage)
	}
	if strings.Contains(oe.Hint, "doctor") || !strings.Contains(oe.Hint, "`zoyya version`") {
		t.Fatalf("hint %q; want `zoyya version` and no command that is not built", oe.Hint)
	}
}

func TestReadRequestAllowsDepthUpToTheLimit(t *testing.T) {
	// The request object is depth 1 and args depth 2.
	n := MaxDepth - 2
	s := `{"api":1,"id":"` + goodID + `","command":"status","args":{"a":` + strings.Repeat(`[`, n) + strings.Repeat(`]`, n) + `}}`
	if _, err := ReadRequest(line(s)); err != nil {
		t.Fatalf("depth %d: %v", MaxDepth, err)
	}
}

func TestDepthIgnoresBracketsInStrings(t *testing.T) {
	s := `{"a":"` + strings.Repeat(`[{`, MaxDepth) + `\"[["}`
	if !depthWithin([]byte(s), 1) {
		t.Fatal("brackets inside a string were counted")
	}
}

func TestNewIDIsAValidID(t *testing.T) {
	a, b := NewID(), NewID()
	if !validID(a) || !validID(b) || a == b {
		t.Fatalf("ids %q %q", a, b)
	}
}

func TestResponseCarriesTheIDAndTheEnvelope(t *testing.T) {
	var buf bytes.Buffer
	err := WriteResponse(&buf, Response{ID: goodID, Envelope: out.Envelope{OK: false, Command: "status",
		Error: out.Errf(out.NeedsPerson, "", "a person must run this")}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["id"] != goodID || m["ok"] != false || m["command"] != "status" {
		t.Fatalf("got %s", buf.String())
	}
	meta, _ := m["meta"].(map[string]any)
	if meta["contract"] != float64(out.Contract) {
		t.Fatalf("contract missing: %s", buf.String())
	}
	if e, _ := m["error"].(map[string]any); e["code"] != string(out.NeedsPerson) || e["hint"] == "" {
		t.Fatalf("error: %s", buf.String())
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) || bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
		t.Fatal("a response is one line")
	}
}

// The wire format is shared by the command line and the daemon on every
// system, so it holds no platform code.
func TestAPIImportsNoPlatformPackage(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range pkg.Imports {
		for _, b := range []string{"os", "os/exec", "syscall", "unsafe", "golang.org/x/sys"} {
			if imp == b || strings.HasPrefix(imp, b+"/") {
				t.Errorf("imports %q", imp)
			}
		}
	}
}

// encoding/json matches keys without case and lets the last duplicate win.
// The socket takes each key once, in exactly the case it is written.
func TestReadRequestRefusesKeysInAnotherCase(t *testing.T) {
	for _, s := range []string{
		`{"API":1,"id":"` + goodID + `","command":"status"}`,
		`{"api":1,"Id":"` + goodID + `","command":"status"}`,
		`{"api":1,"id":"` + goodID + `","command":"status","caller":{"Agent":true}}`,
		`{"api":1,"id":"` + goodID + `","command":"status","approve":{"YES":true}}`,
	} {
		if _, err := ReadRequest(line(s)); codeOf(err) != string(out.CodeUsage) {
			t.Errorf("%s: err = %v; want %s", s, err, out.CodeUsage)
		}
	}
}

func TestReadRequestRefusesDuplicateKeys(t *testing.T) {
	for _, s := range []string{
		`{"api":1,"id":"` + goodID + `","command":"status","command":"import"}`,
		`{"api":1,"id":"` + goodID + `","command":"status","caller":{"agent":true,"agent":false}}`,
		`{"api":1,"id":"` + goodID + `","command":"status","args":{"a":1,"a":2}}`,
		`{"api":1,"id":"` + goodID + `","command":"status","args":{"a":[{"b":1,"b":1}]}}`,
	} {
		if _, err := ReadRequest(line(s)); codeOf(err) != string(out.CodeUsage) {
			t.Errorf("%s: err = %v; want %s", s, err, out.CodeUsage)
		}
	}
}

// The keys inside args belong to the command, which reads them itself.
func TestReadRequestTakesArgsKeysInAnyCase(t *testing.T) {
	s := `{"api":1,"id":"` + goodID + `","command":"status","args":{"Name":1,"name":2,"x":{"Name":1}}}`
	if _, err := ReadRequest(line(s)); err != nil {
		t.Fatal(err)
	}
}

func FuzzReadRequest(f *testing.F) {
	f.Add(`{"api":1,"id":"` + goodID + `","command":"status"}`)
	f.Add(`{"api":1,"id":"` + goodID + `","command":"rule create","args":{"a":[1,2,{"b":"\"]"}]}}`)
	f.Add(`[[[[`)
	f.Fuzz(func(t *testing.T, s string) {
		req, err := ReadRequest(strings.NewReader(s))
		if err != nil {
			if codeOf(err) == "" {
				t.Fatalf("an untyped error from a reader that cannot fail: %v", err)
			}
			return
		}
		if req.API != Version || !validID(req.ID) || !validCommand(req.Command) {
			t.Fatalf("accepted %+v", req)
		}
	})
}
