package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/store"
)

func arow(seq int64, who, account, command, outcome, args string) api.AuditRow {
	return api.AuditRow{Seq: seq, At: "2026-12-01T09:00:00Z", Who: who, Account: account, Command: command,
		Args: json.RawMessage(args), Outcome: outcome, Prev: strings.Repeat("0", 64), Hash: strings.Repeat("a", 64)}
}

// auditPages answers audit list with the pages given, in turn, and keeps the
// requests.
func auditPages(ps ...api.AuditListData) *daemonStub {
	i := 0
	return &daemonStub{answer: func(req api.Request) (api.Response, error) {
		if i >= len(ps) {
			return api.Response{}, errors.New("no more pages in the stub")
		}
		p := ps[i]
		i++
		if p.Entries == nil {
			p.Entries = []api.AuditRow{}
		}
		return api.Response{ID: req.ID, Envelope: out.Envelope{OK: true, Command: req.Command, Data: p}}, nil
	}}
}

func auditArgsOf(t *testing.T, req api.Request) api.AuditListArgs {
	t.Helper()
	var a api.AuditListArgs
	dec := json.NewDecoder(bytes.NewReader(req.Args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("args %s: %v", req.Args, err)
	}
	return a
}

func TestAuditListSendsTheFlagsAsArguments(t *testing.T) {
	d := auditPages(api.AuditListData{Accounts: "all"})
	before := time.Now()
	r := runWith(t, d, false, caller.Person, "audit", "list", "--who", "break-glass", "--since", "7d",
		"--until", "2026-12-23T10:00:00+07:00", "--limit", "7")
	if r.code != 0 {
		t.Fatalf("exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	a := auditArgsOf(t, d.reqs[0])
	since, err := time.Parse(time.RFC3339, a.Since)
	if err != nil || since.After(before.Add(-7*24*time.Hour+time.Second)) || since.Before(before.Add(-7*24*time.Hour-5*time.Second)) {
		t.Fatalf("since %q", a.Since)
	}
	want := api.AuditListArgs{Who: "break-glass", Since: a.Since, Until: "2026-12-23T03:00:00Z", Limit: 7}
	if a != want || d.reqs[0].Command != "audit list" || d.reqs[0].DryRun {
		t.Fatalf("args %+v\nwant %+v", a, want)
	}
	for flags, wantArgs := range map[string]api.AuditListArgs{
		"":            {Limit: defaultListLimit},
		"-n=0":        {Limit: pageRows},
		"--who=agent": {Who: "agent", Limit: defaultListLimit},
	} {
		d := auditPages(api.AuditListData{Accounts: "all"})
		args := []string{"audit", "list"}
		if flags != "" {
			args = append(args, flags)
		}
		if r := runWith(t, d, false, caller.Person, args...); r.code != 0 || auditArgsOf(t, d.reqs[0]) != wantArgs {
			t.Errorf("%q: exit %d, args %s", flags, r.code, d.reqs[0].Args)
		}
	}
}

// A bad flag is refused by the command line, and nothing is sent.
func TestAuditListRefusesBadFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--who", "root"},
		{"--who", "Agent"},
		{"--since", "soon"},
		{"--since", "2026-12-02", "--until", "2026-12-01"},
		{"--limit", "-1"},
		{"--limit", "many"},
		{"somename"},
	} {
		d := auditPages()
		r := runWith(t, d, false, caller.Person, append([]string{"audit", "list"}, args...)...)
		if r.code != out.ExitUsage || len(d.reqs) != 0 {
			t.Errorf("%v: exit %d, %d requests", args, r.code, len(d.reqs))
		}
	}
	d := auditPages()
	if r := runWith(t, d, false, caller.Person, "audit", "check", "somename"); r.code != out.ExitUsage || len(d.reqs) != 0 {
		t.Errorf("audit check with a name: exit %d", r.code)
	}
}

// The command line reads pages below the last row until it has its limit,
// and prints the rows the oldest first.
func TestAuditListReadsPagesAndPrintsTheOldestFirst(t *testing.T) {
	d := auditPages(
		api.AuditListData{Accounts: "all", Entries: []api.AuditRow{arow(5, "agent", "0", "config set", "ok", "{}"),
			arow(4, "agent", "0", "config set", "ok", "{}")}, More: true},
		api.AuditListData{Accounts: "all", Entries: []api.AuditRow{arow(3, "agent", "0", "config set", "ok", "{}"),
			arow(2, "agent", "0", "config set", "ok", "{}")}, More: true},
		api.AuditListData{Accounts: "all", Entries: []api.AuditRow{arow(1, "agent", "0", "config set", "ok", "{}")}},
	)
	r := runWith(t, d, false, caller.Person, "audit", "list", "--limit", "0")
	e := jsonOf(t, r)
	var data auditListData
	if err := json.Unmarshal(e.Data, &data); err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, row := range data.Entries {
		got = append(got, row.Seq)
	}
	if r.code != 0 || fmt.Sprint(got) != "[1 2 3 4 5]" || data.More || data.Accounts != "all" {
		t.Fatalf("exit %d rows %v more %v", r.code, got, data.More)
	}
	if b := []int64{auditArgsOf(t, d.reqs[1]).Before, auditArgsOf(t, d.reqs[2]).Before}; fmt.Sprint(b) != "[4 2]" {
		t.Fatalf("before %v; want below the last row of each page", b)
	}
	checkSnakeKeys(t, e.Data)

	// A limit inside the rows there are says more.
	d = auditPages(api.AuditListData{Accounts: "all", Entries: []api.AuditRow{arow(5, "agent", "0", "config set", "ok", "{}"),
		arow(4, "agent", "0", "config set", "ok", "{}")}, More: true})
	r = runWith(t, d, true, caller.Person, "audit", "list", "--limit", "2")
	if r.code != 0 || auditArgsOf(t, d.reqs[0]).Limit != 2 || !strings.HasSuffix(r.stdout, "The newest 2 are shown; --limit 0 shows every one.\n") {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
}

func TestAuditListText(t *testing.T) {
	rows := []api.AuditRow{
		arow(12, "person", "0", "service stop", "ok", `{"person-check":"polkit","reason":"confirmed","request":"0123456789abcdef"}`),
		arow(11, "agent", "1000", "config set", "NEEDS_PERSON", `{"key":"mode","value":"silent allow"}`),
		arow(10, "file", "", "hand edit", "ok", `{"file":"rules.toml"}`),
	}
	rows[0].Ref = 9
	rows[1].AgentName = "An \x1b[31mAI\nagent"
	rows[1].Program = "/tmp/\x1b]0;x\x07evil"
	rows[2].DryRun = true
	r := runWith(t, auditPages(api.AuditListData{Accounts: "own", Entries: rows}), true, caller.Person, "audit", "list")
	at := localTime("2026-12-01T09:00:00Z")
	want := "" +
		"ROW     TIME                 WHO          ACCOUNT  COMMAND             OUTCOME         DETAILS\n" +
		"10      " + at + "  file                  hand edit           ok              dry run, file=rules.toml\n" +
		"11      " + at + "  agent        1000     config set          NEEDS_PERSON    agent \"An \\x1b[31mAI\\nagent\", program \"/tmp/\\x1b]0;x\\aevil\", key=mode, value=\"silent allow\"\n" +
		"12      " + at + "  person       0        service stop        ok              outcome of row 9, person-check=polkit, reason=confirmed, request=0123456789abcdef\n" +
		"Only your account's rows are shown; with sudo, every account's.\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
}

// Text that is not one JSON object of texts is shown as it is, made plain.
func TestAuditListTextOfArgumentsOfAnotherShape(t *testing.T) {
	for args, want := range map[string]string{
		`{}`:                 "",
		`{"n":3,"m":null}`:   "m=null, n=3",
		`["a","b"]`:          `["a","b"]`,
		`{"a":"x\u001by"}`:   "a=x?y",
		`{"a":"","b":"c=d"}`: `a="", b="c=d"`,
	} {
		if got := plain(strings.Join(argsText(json.RawMessage(args)), ", ")); got != want {
			t.Errorf("%s: %q, want %q", args, got, want)
		}
	}
}

func TestAuditListTextWithNoRows(t *testing.T) {
	r := runWith(t, auditPages(api.AuditListData{Accounts: "all"}), true, caller.Person, "audit", "list")
	if r.code != 0 || r.stdout != "No rows yet: zoyyad writes a row for each change and each answer of the person check.\n" {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
	r = runWith(t, auditPages(api.AuditListData{Accounts: "own"}), true, caller.Person, "audit", "list", "--who", "file")
	if r.code != 0 || r.stdout != "No row matches.\nOnly your account's rows are shown; with sudo, every account's.\n" {
		t.Fatalf("exit %d %q", r.code, r.stdout)
	}
}

func TestAuditCheckText(t *testing.T) {
	hash := strings.Repeat("b", 64)
	for name, c := range map[string]struct {
		data api.AuditCheckData
		rows string
	}{
		"whole":  {api.AuditCheckData{Rows: 42, From: api.AuditHead{Hash: strings.Repeat("0", 64)}, Head: api.AuditHead{Seq: 42, Hash: hash}}, "rows   42, rows 1 to 42\n"},
		"pruned": {api.AuditCheckData{Rows: 10, From: api.AuditHead{Seq: 100, Hash: hash}, Head: api.AuditHead{Seq: 110, Hash: hash}}, "rows   10, rows 101 to 110; rows up to 100 were pruned\n"},
		"empty":  {api.AuditCheckData{From: api.AuditHead{Hash: strings.Repeat("0", 64)}, Head: api.AuditHead{Hash: strings.Repeat("0", 64)}}, "rows   0: nothing is recorded yet\n"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runWith(t, okData(c.data), true, caller.Person, "audit", "check")
			if r.code != 0 || !strings.HasPrefix(r.stdout, "The record of changes checks: no row was changed, removed, moved or put in.\n"+c.rows) ||
				!strings.Contains(r.stdout, fmt.Sprintf("head   row %d, %s\n", c.data.Head.Seq, c.data.Head.Hash)) ||
				!strings.Contains(r.stdout, "not rows rewritten by root") {
				t.Fatalf("exit %d\n%s", r.code, r.stdout)
			}
		})
	}
}

func TestAuditCheckJSON(t *testing.T) {
	d := okData(api.AuditCheckData{Rows: 3, From: api.AuditHead{Hash: strings.Repeat("0", 64)}, Head: api.AuditHead{Seq: 3, Hash: strings.Repeat("c", 64)}})
	r := runWith(t, d, false, caller.Agent, "audit", "check")
	e := jsonOf(t, r)
	if r.code != 0 || !e.OK || e.Command != "audit check" || len(d.reqs) != 1 || d.reqs[0].Command != "audit check" ||
		len(d.reqs[0].Args) != 0 || !d.reqs[0].Caller.Agent {
		t.Fatalf("exit %d %+v %+v", r.code, e, d.reqs)
	}
	checkSnakeKeys(t, e.Data)
	if !strings.Contains(string(e.Data), `"head":{"seq":3,"hash":"cccc`) {
		t.Fatalf("data %s", e.Data)
	}
}

// zoyyad's refusals reach the caller with their code and exit code, and a
// zoyyad that does not answer is SERVICE_UNREACHABLE.
func TestAuditCommandsPassOnRefusals(t *testing.T) {
	for _, command := range [][]string{{"audit", "list"}, {"audit", "check"}} {
		for code, exit := range map[out.Code]int{
			out.AuditInvalid:  out.ExitUsage,
			out.LogFailed:     out.ExitFor(out.LogFailed),
			out.ServiceDenied: out.ExitFor(out.ServiceDenied),
		} {
			r := runWith(t, refuses(code, "why", "what to do"), false, caller.Person, command...)
			e := jsonOf(t, r)
			if r.code != exit || e.Error == nil || e.Error.Code != string(code) {
				t.Errorf("%v %s: exit %d %+v", command, code, r.code, e.Error)
			}
		}
		r := runWith(t, down(errors.New("connection refused")), true, caller.Person, command...)
		if r.code != out.ExitUnreachable || !strings.Contains(r.stderr, "SERVICE_UNREACHABLE") {
			t.Errorf("%v with zoyyad down: exit %d %q", command, r.code, r.stderr)
		}
	}
}

// The authors --who takes are the authors the store writes, in its order.
func TestAuditAuthorsAreTheStores(t *testing.T) {
	var want []string
	for _, w := range store.Authors() {
		want = append(want, string(w))
	}
	if !slices.Equal(authors, want) {
		t.Fatalf("--who takes %v; the store writes %v", authors, want)
	}
}
