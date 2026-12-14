package out

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The numbers are public: agents branch on them. They are the numbers of
// komando's table, with the same meaning.
func TestExitCodesAreTheContract(t *testing.T) {
	want := map[string]int{
		"ok": 0, "error": 1, "usage": 2, "not found": 3, "unreachable": 4,
		"denied": 5, "approval": 6, "timeout": 7, "conflict": 8,
	}
	got := map[string]int{
		"ok": ExitOK, "error": ExitError, "usage": ExitUsage, "not found": ExitNotFound,
		"unreachable": ExitUnreachable, "denied": ExitDenied, "approval": ExitApproval,
		"timeout": ExitTimeout, "conflict": ExitConflict,
	}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%s = %d, want %d", name, got[name], n)
		}
	}
}

func TestWriteSuccessEnvelope(t *testing.T) {
	var b bytes.Buffer
	env := Envelope{OK: true, Command: "version", Data: map[string]string{"version": "1.2.3"}, Meta: Meta{Version: "1.2.3", DurationMS: 5}}
	if err := Write(&b, env, false); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatalf("not one JSON object: %v: %q", err, b.String())
	}
	if m["ok"] != true || m["command"] != "version" {
		t.Fatalf("envelope = %v", m)
	}
	if _, has := m["error"]; has {
		t.Fatal("success envelope has an error field")
	}
	meta := m["meta"].(map[string]any)
	if meta["contract"] != float64(Contract) || meta["version"] != "1.2.3" || meta["duration_ms"] != float64(5) {
		t.Fatalf("meta = %v", meta)
	}
	if _, has := meta["truncated"]; has {
		t.Fatal("meta.truncated is set on a run that did not stop at --limit")
	}
	if !strings.HasSuffix(b.String(), "\n") || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("want one line ending in a newline, got %q", b.String())
	}
}

// meta.truncated and meta.would_need are part of the contract.
func TestMetaCarriesTruncatedAndWouldNeed(t *testing.T) {
	var b bytes.Buffer
	env := Envelope{OK: true, Command: "rule list", Meta: Meta{Truncated: true, WouldNeed: []string{"--yes"}}}
	if err := Write(&b, env, false); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Meta struct {
			Contract  int      `json:"contract"`
			Truncated bool     `json:"truncated"`
			WouldNeed []string `json:"would_need"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Meta.Contract != Contract || !m.Meta.Truncated || len(m.Meta.WouldNeed) != 1 || m.Meta.WouldNeed[0] != "--yes" {
		t.Fatalf("meta = %+v", m.Meta)
	}
}

func TestWriteErrorEnvelopeAlwaysHasAHint(t *testing.T) {
	var b bytes.Buffer
	e := Errf(RuleNotFound, "", "no rule numbered %q", "x")
	if err := Write(&b, Envelope{Command: "rule show", Error: e}, false); err != nil {
		t.Fatal(err)
	}
	var m struct {
		OK    bool `json:"ok"`
		Error struct {
			Code, Message, Hint string
		} `json:"error"`
	}
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.OK || m.Error.Code != "RULE_NOT_FOUND" || m.Error.Message != `no rule numbered "x"` || m.Error.Hint == "" {
		t.Fatalf("error = %+v", m)
	}
	if e.Exit != ExitNotFound {
		t.Fatalf("exit = %d, want %d: the exit code comes from the code's row", e.Exit, ExitNotFound)
	}
}

func TestEveryExitCodeHasADefaultHint(t *testing.T) {
	for _, n := range []int{ExitError, ExitUsage, ExitNotFound, ExitUnreachable, ExitDenied, ExitApproval, ExitTimeout, ExitConflict} {
		if DefaultHint(n) == "" {
			t.Errorf("exit %d has no default hint", n)
		}
	}
}

func TestUsageError(t *testing.T) {
	e := Usage("bad flag %s", "--x")
	if e.Exit != ExitUsage || e.Code != "USAGE" || e.Message != "bad flag --x" || e.Hint != UsageHint {
		t.Fatalf("usage error = %+v", e)
	}
	if e.Error() != "USAGE: bad flag --x" {
		t.Fatalf("Error() = %q", e.Error())
	}
}

func TestSuggestionIsAdditive(t *testing.T) {
	var b bytes.Buffer
	e := Usage("unknown command").WithSuggestion("zoyya rule list")
	if err := Write(&b, Envelope{Command: "", Error: e}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"suggestion":"zoyya rule list"`) {
		t.Fatalf("no suggestion in %q", b.String())
	}
	b.Reset()
	if err := Write(&b, Envelope{Command: "", Error: Usage("x")}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "suggestion") {
		t.Fatalf("an error without a suggestion has the field: %q", b.String())
	}
}

func TestWriteDoesNotEscapeHTML(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, Envelope{OK: true, Command: "x", Data: "a<b&c"}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "a<b&c") {
		t.Fatalf("html was escaped: %q", b.String())
	}
	b.Reset()
	if err := Write(&b, Envelope{Command: "x", Error: Errf(NotBuilt, "", "a<b")}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "a<b") {
		t.Fatalf("html was escaped in an error: %q", b.String())
	}
}

func TestPrettyWritesIndentedJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, Envelope{OK: true, Command: "x"}, true); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") < 3 {
		t.Fatalf("not indented: %q", b.String())
	}
}
