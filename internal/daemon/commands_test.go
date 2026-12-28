//go:build linux || darwin

package daemon

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/managed"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/presence"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
	"github.com/sgnd/zoyya/internal/tier"
)

// fx is a config store and a log in fresh folders, as zoyyad would have them.
type fx struct {
	t     *testing.T
	paths config.Paths
	cfg   *config.Store
	log   *store.Store
}

type fxOpts struct {
	rules, settings string
	anchor          store.Anchor
	noLog           bool
	managed         config.ManagedSource
	managedState    bool            // the managed tier is the managed state in the state folder
	record          config.Recorder // nil: noRecord
	maxAuditRows    int64           // 0: the store's default
}

func newFx(t *testing.T, o fxOpts) *fx {
	t.Helper()
	base := t.TempDir()
	f := &fx{t: t, paths: config.Paths{Dir: filepath.Join(base, "etc"), State: filepath.Join(base, "state")}}
	for name, content := range map[string]string{config.RulesFile: o.rules, config.SettingsFile: o.settings} {
		if content != "" {
			f.put(name, content)
		}
	}
	var err error
	if o.managedState {
		o.managed = managed.Source{Dir: f.paths.State, Owner: me()}
	}
	record := o.record
	if record == nil {
		record = noRecord
	}
	f.cfg, err = config.New(context.Background(), config.Options{Paths: f.paths, Owner: me(), Record: record,
		Managed: o.managed})
	if err != nil {
		t.Fatal(err)
	}
	if !o.noLog {
		f.log, err = store.Open(context.Background(), store.Options{Dir: f.paths.State, Owner: me(), Anchor: o.anchor, MaxAuditRows: o.maxAuditRows})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.log.Close() })
	}
	return f
}

// noRecord takes the row of every change no command makes: these tests count
// the rows of the commands only. zoyyad's own wiring is tested in cmd/zoyyad.
func noRecord(context.Context, config.Change) error { return nil }

func (f *fx) put(name, content string) {
	f.t.Helper()
	if err := os.MkdirAll(f.paths.Dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	p := filepath.Join(f.paths.Dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// read returns a config file, or "" when it is not there.
func (f *fx) read(name string) string {
	b, err := os.ReadFile(filepath.Join(f.paths.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *fx) config(extra func(*Config)) Config {
	c := Config{Ancestors: noAgent, PeerOf: asUID(0), Store: f.cfg, Audit: f.log, Paths: f.paths, Owner: me()}
	if extra != nil {
		extra(&c)
	}
	return c
}

func (f *fx) rows() []store.Row {
	f.t.Helper()
	page, err := f.log.List(context.Background(), store.ListOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	rows := page.Rows
	slices.Reverse(rows) // oldest first
	return rows
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func withArgs(command string, agent bool, args string) api.Request {
	req := request(command, agent)
	req.Args = json.RawMessage(args)
	return req
}

func setReq(key, value string, agent bool) api.Request {
	b, _ := json.Marshal(map[string]string{"key": key, "value": value})
	return withArgs("config set", agent, string(b))
}

func decodeData[T any](t *testing.T, resp api.Response) T {
	t.Helper()
	wantCode(t, resp, "")
	b, err := json.Marshal(resp.Data)
	if err != nil {
		t.Fatal(err)
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

var snakeKey = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// checkSnakeKeys fails for any object key of a JSON value that is not
// snake_case.
func checkSnakeKeys(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if !snakeKey.MatchString(k) {
				t.Errorf("JSON key %q is not snake_case", k)
			}
			checkSnakeKeys(t, e)
		}
	case []any:
		for _, e := range x {
			checkSnakeKeys(t, e)
		}
	}
}

// ---- status

func TestStatusSaysModeProfileRulesGenerationFilesAndTheLastAuditRow(t *testing.T) {
	f := newFx(t, fxOpts{
		rules:    "mode = \"ask\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n",
		settings: "profile = \"office\"\n",
	})
	if _, err := f.log.Audit(context.Background(), store.Entry{Who: store.WhoAgent, Account: "7",
		Command: "rule create", Outcome: "NEEDS_PERSON"}); err != nil {
		t.Fatal(err)
	}
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(request("status", false))
	sd := decodeData[api.StatusData](t, resp)
	if sd.Mode != "silent-allow" || sd.ModeSet != "ask" || sd.FailAction != "open" || sd.Profile != "office" {
		t.Fatalf("mode %q, set %q, fail action %q, profile %q", sd.Mode, sd.ModeSet, sd.FailAction, sd.Profile)
	}
	if sd.RuleCount != 1 || sd.Generation == 0 {
		t.Fatalf("rule count %d, generation %d", sd.RuleCount, sd.Generation)
	}
	if len(sd.Files) != 2 || sd.Files[0].Name != config.RulesFile || sd.Files[1].Name != config.SettingsFile {
		t.Fatalf("files %+v", sd.Files)
	}
	if sd.Log == nil || sd.Log.State != "open" || sd.Log.LastRow == nil ||
		sd.Log.LastRow.Seq != 1 || sd.Log.LastRow.Outcome != "NEEDS_PERSON" {
		t.Fatalf("log %+v", sd.Log)
	}
	// The row names no command and no argument.
	raw, _ := json.Marshal(resp.Data)
	if strings.Contains(string(raw), "rule create") {
		t.Fatalf("status shows the command of an audit row: %s", raw)
	}
	var generic any
	_ = json.Unmarshal(raw, &generic)
	checkSnakeKeys(t, generic)
}

// status shows the mode in force and its fail action; ask, which is not
// built, is shown apart as the mode set, with silent-allow in force.
func TestStatusShowsOnlyTheModeInForce(t *testing.T) {
	for mode, want := range map[string][3]string{
		"silent-allow": {"silent-allow", "open", ""}, "ask": {"silent-allow", "open", "ask"},
		"silent-deny": {"silent-deny", "closed", ""}, "block-all": {"block-all", "closed", ""},
	} {
		f := newFx(t, fxOpts{rules: "mode = \"" + mode + "\"\n"})
		h := start(t, f.config(nil), nil)
		sd := decodeData[api.StatusData](t, h.mustCall(request("status", false)))
		if sd.Mode != want[0] || sd.FailAction != want[1] || sd.ModeSet != want[2] {
			t.Errorf("%s: mode %q, fail action %q, set %q; want %q", mode, sd.Mode, sd.FailAction, sd.ModeSet, want)
		}
	}
}

// A person sets block-all: it is in force at once and waits for its
// confirmation. status says so, with the mode that comes back and when,
// and gives the fail action of that mode meanwhile. The same set again
// confirms it; the confirmation is a person's too, and is in the audit.
func TestConfigSetBlockAllWaitsAndASecondSetConfirmsIt(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"silent-allow\"\n"})
	yes := &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "block-all", false)))
	if !d.Changed || d.Value != "block-all" || d.Waits == nil || d.Waits.To != "silent-allow" || d.Waits.At.IsZero() {
		t.Fatalf("answer %+v", d)
	}
	sd := decodeData[api.StatusData](t, h.mustCall(request("status", false)))
	if sd.Mode != "block-all" || sd.FailAction != "open" || sd.Waits == nil || sd.Waits.To != "silent-allow" {
		t.Fatalf("status while it waits: mode %q, fail %q, waits %+v", sd.Mode, sd.FailAction, sd.Waits)
	}
	// An agent cannot confirm it.
	wantCode(t, h.mustCall(setReq("mode", "block-all", true)), out.NeedsPerson)
	d = decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "block-all", false)))
	if !d.Changed || d.Waits != nil {
		t.Fatalf("the confirmation answered %+v", d)
	}
	sd = decodeData[api.StatusData](t, h.mustCall(request("status", false)))
	if sd.Mode != "block-all" || sd.FailAction != "closed" || sd.Waits != nil {
		t.Fatalf("status once confirmed: mode %q, fail %q, waits %+v", sd.Mode, sd.FailAction, sd.Waits)
	}
	if len(yes.calls) != 2 {
		t.Fatalf("%d person checks; want one for the set and one for its confirmation", len(yes.calls))
	}
	if ch := changeRows(f.rows()); len(ch) != 4 || ch[2].Who != store.WhoPerson {
		t.Fatalf("audit %+v; want the set and its confirmation, each with its outcome", ch)
	}
}

// A hand edit that loosens is held; status says which part and the command
// that applies it.
func TestStatusNamesTheImportCommandWhenPartsAreHeld(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"silent-deny\"\n"})
	f.put(config.RulesFile, "mode = \"silent-allow\"\n")
	f.cfg.Reload(context.Background())
	h := start(t, f.config(nil), nil)
	sd := decodeData[api.StatusData](t, h.mustCall(request("status", false)))
	if sd.Mode != "silent-deny" {
		t.Fatalf("mode %q; the loosening edit must not be in force", sd.Mode)
	}
	var rf config.FileState
	for _, fs := range sd.Files {
		if fs.Name == config.RulesFile {
			rf = fs
		}
	}
	if len(rf.Held) == 0 || !strings.Contains(rf.Import, "zoyya import ") || !strings.Contains(rf.Import, config.RulesFile) {
		t.Fatalf("rules file state %+v; want held parts and the import command", rf)
	}
}

func TestStatusWithoutAStoreOrALogStillAnswers(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	sd := decodeData[api.StatusData](t, h.mustCall(request("status", false)))
	if sd.Service != "running" || sd.Mode != "" || sd.RuleCount != 0 || sd.Log != nil || len(sd.Files) != 0 {
		t.Fatalf("status %+v", sd)
	}
}

// ---- config get and show

func TestConfigShowListsExactlyTheTableOfKeys(t *testing.T) {
	// The settings table of the spec, written out by hand.
	want := []string{"mode", "profile", "ask-scope", "allow-platform", "allow-installed", "allow-dns",
		"allow-localhost", "allow-simulators", "make-rules", "unknown-network", "show-other-users",
		"agent-read", "retention", "dns.resolver", "dns.fallback", "dns.except"}
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	show := decodeData[config.ShowData](t, h.mustCall(request("config show", false)))
	var got []string
	for _, s := range show.Settings {
		got = append(got, s.Key)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("config show keys\n%v\nwant\n%v", got, want)
	}
	// Every key of the table has help, and every key of the help is a key.
	if !slices.Equal(config.HelpKeys(), want) {
		t.Fatalf("help keys %v", config.HelpKeys())
	}
	raw, _ := json.Marshal(show)
	var generic any
	_ = json.Unmarshal(raw, &generic)
	checkSnakeKeys(t, generic)
}

func TestConfigGetAnswersOneSetting(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"ask\"\n", settings: "retention = \"90d\"\ndns.except = [\"lan\"]\n"})
	h := start(t, f.config(nil), nil)
	get := func(key string) api.ConfigGetData {
		return decodeData[api.ConfigGetData](t, h.mustCall(withArgs("config get", false, `{"key":"`+key+`"}`)))
	}
	if d := get("mode"); d.Key != "mode" || d.Value != "ask" || !d.Set {
		t.Errorf("mode %+v", d)
	}
	if d := get("retention"); d.Value != "90d" || !d.Set {
		t.Errorf("retention %+v", d)
	}
	if d := get("allow-dns"); d.Value != "on" || d.Set {
		t.Errorf("allow-dns %+v; want the default, not set", d)
	}
	if d := get("dns.except"); !slices.Equal(anyStrings(d.Value), []string{"lan"}) {
		t.Errorf("dns.except %+v", d)
	}
}

func anyStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func TestConfigGetRefusesAnUnknownKeyAndBadArgs(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	for _, args := range []string{`{"key":"nope"}`, `{}`, `{"key":7}`, `{"key":"mode","extra":1}`, ``} {
		wantCode(t, h.mustCall(withArgs("config get", false, args)), out.CodeUsage)
	}
}

// ---- config set

func TestConfigSetLooseningByAnAgentIsNeedsPerson(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"silent-deny\"\n", settings: "agent-read = \"off\"\n"})
	h := start(t, f.config(nil), nil)
	for _, c := range []struct{ key, value, file string }{
		{"mode", "silent-allow", config.RulesFile},
		{"show-other-users", "on", config.SettingsFile},
		{"agent-read", "on", config.SettingsFile},
		{"profile", "work", config.SettingsFile},
		{"retention", "7d", config.SettingsFile},
	} {
		beforeRules, beforeSettings := f.read(config.RulesFile), f.read(config.SettingsFile)
		resp := h.mustCall(setReq(c.key, c.value, true))
		wantCode(t, resp, out.NeedsPerson)
		if !strings.Contains(resp.Error.Hint, "sudo zoyya config set "+c.key+" "+c.value) {
			t.Errorf("%s %s: hint %q does not name the exact command", c.key, c.value, resp.Error.Hint)
		}
		if f.read(config.RulesFile) != beforeRules || f.read(config.SettingsFile) != beforeSettings {
			t.Errorf("%s %s: a refused change wrote a file", c.key, c.value)
		}
	}
	// The first refusal is written, as a refusal by an agent; the other
	// four within the minute are folded into the next row's count. No
	// change is written.
	wantRefusals(t, f.rows(), 1, store.WhoAgent)
}

// The hint is pasted into a terminal: a value is quoted so that it cannot
// run anything.
func TestConfigSetHintQuotesTheValue(t *testing.T) {
	// No key built in this release takes a value that needs quotes, so the
	// quoting of the hint is checked on its own.
	if got, want := shellQuote("https://dns.example/q?a=1;touch$IFS/x"), "'https://dns.example/q?a=1;touch$IFS/x'"; got != want {
		t.Errorf("shellQuote = %s; want %s", got, want)
	}
	// A value with a quote in it cannot break out either.
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Errorf("shellQuote = %s; want the quote escaped", got)
	}
	if got := shellQuote("work"); got != "work" {
		t.Errorf("shellQuote = %s; want a plain word left as it is", got)
	}
}

func TestConfigSetTighteningWritesTheAuditRowThenTheConfig(t *testing.T) {
	var mu sync.Mutex
	type seen struct {
		seq    int64
		config string
	}
	var anchors []seen
	var f *fx
	anchor := anchorFunc(func(h store.Head) {
		mu.Lock()
		defer mu.Unlock()
		anchors = append(anchors, seen{h.Seq, f.read(config.SettingsFile)})
	})
	f = newFx(t, fxOpts{settings: "profile = \"work\"\n", anchor: anchor})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(setReq("agent-read", "off", true))
	d := decodeData[api.ConfigSetData](t, resp)
	if !d.Changed || d.Key != "agent-read" || d.Value != "off" || d.OldValue != "on" {
		t.Fatalf("answer %+v", d)
	}
	const before = "profile = \"work\"\n"
	const after = "profile = \"work\"\nagent-read = \"off\"\n"
	if got := f.read(config.SettingsFile); got != after {
		t.Fatalf("config.toml = %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(anchors) != 2 {
		t.Fatalf("%d audit rows written; want the row before the write and the outcome row", len(anchors))
	}
	if anchors[0].config != before {
		t.Fatalf("when the first audit row was written config.toml was %q; the row must come first", anchors[0].config)
	}
	if anchors[1].config != after {
		t.Fatalf("when the outcome row was written config.toml was %q", anchors[1].config)
	}
	rows := f.rows()
	if len(rows) != 2 || rows[0].Outcome != store.OutcomePending || rows[1].Outcome != store.OutcomeOK || rows[1].Ref != rows[0].Seq {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].Command != "config set" || rows[0].Who != store.WhoAgent || string(rows[0].Args) != `{"key":"agent-read","value":"off"}` {
		t.Fatalf("row %+v", rows[0])
	}
	if rows[0].StateBefore != sha(before) || rows[1].StateAfter != sha(after) {
		t.Fatalf("state before %q after %q", rows[0].StateBefore, rows[1].StateAfter)
	}
}

type anchorFunc func(store.Head)

func (a anchorFunc) Anchor(h store.Head) { a(h) }

// The mode lives in rules.toml: a change of it keeps the rules and leaves
// config.toml alone. silent-allow is the one mode a command can set in this
// release; from a hand-written silent-deny it loosens the file, so a person
// confirms it.
func TestConfigSetModeWritesRulesToml(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"silent-deny\"\n\n[[rule]]\nprogram = \"/usr/bin/curl\"\naction = \"deny\"\n"})
	yes := &fakePerson{yes: true}
	h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("mode", "silent-allow", false)))
	if !d.Changed || d.OldValue != "silent-deny" || d.Value != "silent-allow" {
		t.Fatalf("answer %+v", d)
	}
	got := f.read(config.RulesFile)
	if !strings.Contains(got, `mode = "silent-allow"`) || !strings.Contains(got, `/usr/bin/curl`) {
		t.Fatalf("rules.toml = %q", got)
	}
	if f.read(config.SettingsFile) != "" {
		t.Fatal("config.toml was written for a change of mode")
	}
	rows := f.rows()
	if ch := changeRows(rows); len(ch) != 2 || ch[0].Who != store.WhoPerson || ch[0].Account != "0" {
		t.Fatalf("rows %+v", rows)
	}
}

// A write that cannot be audited is refused, and nothing changes.
func TestConfigSetIsRefusedWhenTheAuditCannotBeWritten(t *testing.T) {
	cases := map[string]func(*fx) Config{
		"the log is closed": func(f *fx) Config {
			if err := f.log.Close(); err != nil {
				f.t.Fatal(err)
			}
			return f.config(nil)
		},
		"no log is wired": func(f *fx) Config { return f.config(func(c *Config) { c.Audit = nil }) },
		"the log did not open": func(f *fx) Config {
			return f.config(func(c *Config) { c.Audit, c.LogProblem = nil, errors.New("disk is full") })
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, fxOpts{settings: "profile = \"work\"\n", rules: "mode = \"silent-deny\"\n"})
			cfg := mk(f)
			cfg.Person = &fakePerson{yes: true}
			h := start(t, cfg, nil)
			gen := f.cfg.Current().Generation()
			for _, key := range []string{"agent-read", "mode"} {
				value := map[string]string{"agent-read": "off", "mode": "silent-allow"}[key]
				wantCode(t, h.mustCall(setReq(key, value, false)), out.LogFailed)
			}
			if f.read(config.SettingsFile) != "profile = \"work\"\n" || f.read(config.RulesFile) != "mode = \"silent-deny\"\n" {
				t.Fatal("a change that could not be audited was written")
			}
			if f.cfg.Current().Generation() != gen {
				t.Fatal("a change that could not be audited is in force")
			}
		})
	}
}

func TestConfigSetByAUserNeedsAdminAndChangesNothing(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.PeerOf = asUID(me() + 1000) }), nil)
	for _, agent := range []bool{false, true} {
		wantCode(t, h.mustCall(setReq("agent-read", "off", agent)), out.AdminRequired)
	}
	if f.read(config.SettingsFile) != "" || len(f.rows()) != 0 {
		t.Fatal("a refused change left a trace")
	}
}

func TestConfigSetRefusesABadKeyOrValueBeforeTheTier(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	for _, c := range []struct{ key, value string }{
		{"nope", "on"}, {"mode", "loud"}, {"agent-read", "maybe"}, {"retention", "forever"},
	} {
		for _, agent := range []bool{false, true} {
			resp := h.mustCall(setReq(c.key, c.value, agent))
			wantCode(t, resp, out.CodeUsage)
			if strings.Contains(resp.Error.Hint, "sudo") {
				t.Errorf("%s %s: a hint with a command for a value that was refused: %q", c.key, c.value, resp.Error.Hint)
			}
		}
	}
	for _, args := range []string{`{"key":"mode"}`, `{"value":"ask"}`, `{"key":"mode","value":3}`, ``, `{"key":"mode","value":"ask","x":1}`} {
		wantCode(t, h.mustCall(withArgs("config set", false, args)), out.CodeUsage)
	}
	if f.read(config.SettingsFile) != "" || f.read(config.RulesFile) != "" || len(f.rows()) != 0 {
		t.Fatal("a refused change left a trace")
	}
}

func TestConfigSetOfTheValueInForceWritesAndRecordsNothing(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	d := decodeData[api.ConfigSetData](t, h.mustCall(setReq("agent-read", "on", false)))
	if d.Changed {
		t.Fatalf("answer %+v; the value was in force", d)
	}
	if f.read(config.SettingsFile) != "" || len(f.rows()) != 0 {
		t.Fatal("a change to the value in force left a trace")
	}
}

// described is the Describe of the fakes of the person check.
type described struct{}

func (described) Describe(context.Context) presence.Info {
	return presence.Info{Kind: presence.Polkit, Stops: "fake", CannotStop: "fake"}
}

type fakePerson struct {
	described
	yes   bool
	calls []presence.Challenge
}

func (p *fakePerson) Confirm(_ context.Context, c presence.Challenge) (presence.Kind, error) {
	p.calls = append(p.calls, c)
	if p.yes {
		return presence.Polkit, nil
	}
	return presence.Polkit, presence.ErrRefused
}

// With no person check a person's loosening waits too: the seam is typed and
// nothing is built behind it.
func TestConfigSetLooseningByAPersonWithoutACheckIsNeedsPerson(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(setReq("show-other-users", "on", false))
	wantCode(t, resp, out.NeedsPerson)
	if !strings.Contains(resp.Error.Hint, "zoyya config set show-other-users on") {
		t.Fatalf("hint %q", resp.Error.Hint)
	}
	if f.read(config.SettingsFile) != "" {
		t.Fatal("a refused change was written")
	}
	wantRefusals(t, f.rows(), 1, store.WhoAgent)
}

func TestConfigSetLooseningWaitsForThePersonCheck(t *testing.T) {
	no, yes := &fakePerson{}, &fakePerson{yes: true}
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = no }), nil)
	wantCode(t, h.mustCall(setReq("show-other-users", "on", false)), out.NeedsPerson)
	if len(no.calls) != 1 || !strings.Contains(no.calls[0].Text, "show-other-users") {
		t.Fatalf("challenges %+v; want one that says the change", no.calls)
	}
	if f.read(config.SettingsFile) != "" {
		t.Fatal("a change the person refused was written")
	}

	f2 := newFx(t, fxOpts{})
	h2 := start(t, f2.config(func(c *Config) { c.Person = yes }), nil)
	d := decodeData[api.ConfigSetData](t, h2.mustCall(setReq("show-other-users", "on", false)))
	if !d.Changed || f2.read(config.SettingsFile) != "show-other-users = \"on\"\n" {
		t.Fatalf("answer %+v, config.toml %q", d, f2.read(config.SettingsFile))
	}
	rows := f2.rows()
	if len(rows) != 3 || !isPersonRow(rows[0]) || rows[0].Outcome != store.OutcomeOK || rows[0].Who != store.WhoPerson {
		t.Fatalf("rows %+v; want the yes of the person check first", rows)
	}
	if ch := changeRows(rows); len(ch) != 2 || ch[0].Who != store.WhoPerson {
		t.Fatalf("rows %+v", rows)
	}
	// An agent never reaches the person check.
	yes.calls = nil
	wantCode(t, h2.mustCall(setReq("retention", "7d", true)), out.NeedsPerson)
	if len(yes.calls) != 0 {
		t.Fatal("the person check was asked for an agent's change")
	}
}

// ask is not built, so it answers NOT_BUILT and Coming soon, also when the
// file already names it: no person check lets it be written, and none is
// asked.
func TestConfigSetOfAModeThatIsNotBuiltIsRefusedEvenForAPerson(t *testing.T) {
	for _, mode := range []string{"ask"} {
		for _, file := range []string{"", "mode = \"" + mode + "\"\n"} {
			f := newFx(t, fxOpts{rules: file})
			yes := &fakePerson{yes: true}
			h := start(t, f.config(func(c *Config) { c.Person = yes }), nil)
			resp := h.mustCall(setReq("mode", mode, false))
			wantCode(t, resp, out.NotBuilt)
			// The message says Coming soon; the hint says what happens until then, once.
			if resp.Error.Message != "mode "+mode+": Coming soon" || strings.Contains(resp.Error.Hint, "Coming soon") {
				t.Errorf("%s from %q: %q, hint %q; want Coming soon in the message only", mode, file, resp.Error.Message, resp.Error.Hint)
			}
			if f.read(config.RulesFile) != file || len(f.rows()) != 0 {
				t.Errorf("%s from %q: written or recorded", mode, file)
			}
			if len(yes.calls) != 0 {
				t.Errorf("%s from %q: a person was asked to confirm a change that is refused anyway", mode, file)
			}
			// An agent hears the same, and a dry run says so too.
			wantCode(t, h.mustCall(setReq("mode", mode, true)), out.NotBuilt)
			req := setReq("mode", mode, false)
			req.DryRun = true
			wantCode(t, h.mustCall(req), out.NotBuilt)
		}
	}
}

// slowPerson answers the person check only when it is told to.
type slowPerson struct {
	described
	asked   chan struct{}
	release chan struct{}
}

func (p *slowPerson) Confirm(ctx context.Context, _ presence.Challenge) (presence.Kind, error) {
	close(p.asked)
	select {
	case <-p.release:
		return presence.Polkit, nil
	case <-ctx.Done():
		return presence.None, presence.ErrNoAnswer
	}
}

// The writer's lock is not held while a person decides: other changes go
// on. When the file moved in the meantime, the confirmed change is refused
// instead of being written over the newer file.
func TestConfigSetDoesNotHoldTheWriterWhileThePersonDecides(t *testing.T) {
	p := &slowPerson{asked: make(chan struct{}), release: make(chan struct{})}
	f := newFx(t, fxOpts{})
	h := start(t, f.config(func(c *Config) { c.Person = p }), nil)
	first := make(chan api.Response, 1)
	go func() {
		resp, err := h.call(setReq("show-other-users", "on", false))
		if err != nil {
			t.Error(err)
		}
		first <- resp
	}()
	<-p.asked
	second := make(chan api.Response, 1)
	go func() {
		resp, err := h.call(setReq("agent-read", "off", false))
		if err != nil {
			t.Error(err)
		}
		second <- resp
	}()
	select {
	case resp := <-second:
		wantCode(t, resp, "")
	case <-time.After(5 * time.Second):
		close(p.release)
		t.Fatal("a tightening waited for the person check of another change")
	}
	close(p.release)
	wantCode(t, <-first, out.RuleChanged)
	if got := f.read(config.SettingsFile); got != "agent-read = \"off\"\n" {
		t.Fatalf("config.toml = %q; want only the change that was not refused", got)
	}
}

func TestConfigSetDryRunChangesNothingAndListsTheApprovals(t *testing.T) {
	f := newFx(t, fxOpts{})
	for _, c := range []struct {
		name  string
		uid   uint32
		agent bool
		key   string
		value string
		need  []string
	}{
		{"a tightening by an admin", 0, false, "agent-read", "off", nil},
		{"a tightening by a user", me() + 1000, false, "agent-read", "off", []string{"admin rights"}},
		{"a loosening by an admin", 0, false, "show-other-users", "on", []string{"a person's yes at the person check"}},
		{"a loosening by a user", me() + 1000, false, "show-other-users", "on", []string{"admin rights", "a person's yes at the person check"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := start(t, f.config(func(cfg *Config) { cfg.PeerOf = asUID(c.uid) }), nil)
			req := setReq(c.key, c.value, c.agent)
			req.DryRun = true
			resp := h.mustCall(req)
			d := decodeData[api.ConfigSetData](t, resp)
			if !d.DryRun || !d.Changed || d.Value != c.value {
				t.Fatalf("answer %+v", d)
			}
			if !slices.Equal(resp.Meta.WouldNeed, c.need) {
				t.Fatalf("would_need %v; want %v", resp.Meta.WouldNeed, c.need)
			}
			if f.read(config.SettingsFile) != "" || len(f.rows()) != 0 {
				t.Fatal("a dry run wrote a file or an audit row")
			}
		})
	}
	// A dry run of a value that is not valid is still refused.
	h := start(t, f.config(nil), nil)
	req := setReq("agent-read", "maybe", false)
	req.DryRun = true
	wantCode(t, h.mustCall(req), out.CodeUsage)
}

// The outcome row failing after the change happened is not a refusal: the
// change stands and the answer says the row is missing.
func TestConfigSetSaysWhenTheOutcomeRowWasNotWritten(t *testing.T) {
	var f *fx
	var calls int
	anchor := anchorFunc(func(store.Head) {
		calls++
		if calls == 1 { // the pending row is written: the outcome row will fail
			dropAudit(t, f.paths.State)
		}
	})
	f = newFx(t, fxOpts{anchor: anchor})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(setReq("agent-read", "off", false))
	d := decodeData[api.ConfigSetData](t, resp)
	if !d.Changed || f.read(config.SettingsFile) != "agent-read = \"off\"\n" {
		t.Fatalf("answer %+v, config %q", d, f.read(config.SettingsFile))
	}
	if len(resp.Meta.Warnings) == 0 || !strings.Contains(resp.Meta.Warnings[0], "outcome") {
		t.Fatalf("warnings %v; want one about the missing outcome row", resp.Meta.Warnings)
	}
}

func TestHandleChangeRefusesWhatItCannotEnforce(t *testing.T) {
	s, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	ev := func(context.Context, Call) (Need, *out.Error) { return Need{}, nil }
	nop := func(context.Context, Call) (any, *out.Error) { return nil, nil }
	// A read-tier command has no evaluator, and a word that is no command
	// has no tier at all.
	for _, command := range []string{"doctor", "status", "frobnicate"} {
		if err := s.HandleChange(command, ev, nop); err == nil {
			t.Errorf("%s: a handler that nothing enforces was taken", command)
		}
	}
	// A person-tier command is enforced: it waits for the person check.
	if err := s.HandleChange("import", ev, nop); err != nil {
		t.Errorf("a person-tier command with an evaluator: %v", err)
	}
	if err := s.HandleChange("rule create", nil, nop); err == nil {
		t.Error("a change handler with no evaluator was taken")
	}
	if err := s.HandleChange("rule create", ev, nil); err == nil {
		t.Error("a change handler with no handler was taken")
	}
	if err := s.HandleChange("rule create", ev, nop); err != nil {
		t.Errorf("a change-tier command with an evaluator: %v", err)
	}
	if err := s.HandleChange("rule create", ev, nop); err == nil {
		t.Error("a second handler was taken")
	}
}

// An evaluator that judges a call at a tier its row in the tier table does
// not name, or at person tier with no state for the person to confirm
// against, is a bug: the call does not run, a person's yes or not.
func TestAChangeJudgedOutsideItsTierRowDoesNotRun(t *testing.T) {
	for name, c := range map[string]struct {
		command string
		need    Need
	}{
		// rule group create has no person row: nothing may make it one.
		"a tier the row does not name": {"rule group create", Need{Tier: tier.TierPerson, State: "rules.toml abc"}},
		"person tier with no state":    {"rule create", Need{Tier: tier.TierPerson}},
	} {
		t.Run(name, func(t *testing.T) {
			var ran atomic.Bool
			cfg := Config{Ancestors: noAgent, PeerOf: asUID(0), Person: &fakePerson{yes: true}}
			h := start(t, cfg, func(s *Server) {
				ev := func(context.Context, Call) (Need, *out.Error) { return c.need, nil }
				apply := func(context.Context, Call) (any, *out.Error) { ran.Store(true); return nil, nil }
				if err := s.HandleChange(c.command, ev, apply); err != nil {
					t.Fatal(err)
				}
			})
			wantCode(t, h.mustCall(request(c.command, false)), out.TierMissing)
			if ran.Load() {
				t.Fatal("the change ran")
			}
		})
	}
}

// A change is judged again right before it is written. An agent's change
// judged to tighten, that loosens by the time it is written (another change
// moved the state meanwhile), now needs the person: it is refused, never
// written on the first judgement.
func TestATighteningThatLoosensByTheWriteIsRefused(t *testing.T) {
	var calls atomic.Int32
	var ran atomic.Bool
	h := start(t, Config{Ancestors: noAgent, PeerOf: asUID(0)}, func(s *Server) {
		ev := func(context.Context, Call) (Need, *out.Error) {
			if calls.Add(1) == 1 {
				return Need{Tier: tier.TierChange, State: "before"}, nil
			}
			return Need{Tier: tier.TierPerson, State: "after"}, nil
		}
		apply := func(context.Context, Call) (any, *out.Error) { ran.Store(true); return nil, nil }
		if err := s.HandleChange("rule create", ev, apply); err != nil {
			t.Fatal(err)
		}
	})
	wantCode(t, h.mustCall(request("rule create", true)), out.RuleChanged)
	if ran.Load() || calls.Load() != 2 {
		t.Fatalf("ran %v after %d judgements; want no run after two", ran.Load(), calls.Load())
	}
}

// managedPolicy is a managed source a test can change.
type managedPolicy struct {
	mu sync.Mutex
	m  config.Managed
}

func (p *managedPolicy) Managed(context.Context) (config.Managed, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m, nil
}

func (p *managedPolicy) set(m config.Managed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m = m
}

// hookPerson says yes, after it ran its hook.
type hookPerson func()

func (h hookPerson) Confirm(context.Context, presence.Challenge) (presence.Kind, error) {
	h()
	return presence.Polkit, nil
}

func (hookPerson) Describe(context.Context) presence.Info {
	return described{}.Describe(context.Background())
}

// The person said yes to a change against one managed policy. When the
// policy moved before the write, the yes was for another state: the change
// is refused and nothing is written.
func TestConfigSetIsRefusedWhenTheManagedPolicyMovedAfterTheYes(t *testing.T) {
	policy := &managedPolicy{}
	f := newFx(t, fxOpts{managed: policy})
	deny, err := rules.ParseAs([]byte("[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n"), rules.OriginManaged)
	if err != nil {
		t.Fatal(err)
	}
	person := hookPerson(func() {
		policy.set(config.Managed{Rules: deny})
		f.cfg.Reload(context.Background())
	})
	h := start(t, f.config(func(c *Config) { c.Person = person }), nil)
	wantCode(t, h.mustCall(setReq("show-other-users", "on", false)), out.RuleChanged)
	if f.read(config.SettingsFile) != "" || len(changeRows(f.rows())) != 0 {
		t.Fatal("a change confirmed against another managed policy left a trace")
	}
}

// Two changes at once are done one after the other: the second is judged
// against the state the first left.
func TestConfigSetRunsOneAfterTheOther(t *testing.T) {
	f := newFx(t, fxOpts{settings: "show-other-users = \"on\"\n"})
	h := start(t, f.config(nil), nil)
	var wg sync.WaitGroup
	changes := map[string]string{"show-other-users": "off", "agent-read": "off", "retention": "60d"}
	for k, v := range changes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := h.call(setReq(k, v, false))
			if err != nil || !resp.OK {
				t.Errorf("%s: %+v %v", k, resp.Error, err)
			}
		}()
	}
	wg.Wait()
	got := f.read(config.SettingsFile)
	for k, v := range changes {
		if !strings.Contains(got, k+" = \""+v+"\"") {
			t.Errorf("config.toml lost %s: %q", k, got)
		}
	}
	if n := len(f.rows()); n != 2*len(changes) {
		t.Fatalf("%d audit rows; want %d", n, 2*len(changes))
	}
}

// ---- doctor

func checkOf(t *testing.T, d api.DoctorData, name string) api.Check {
	t.Helper()
	for _, c := range d.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", name, d.Checks)
	return api.Check{}
}

// TestNoSensorLineByPlatform: macOS names its sensor Coming soon; Linux
// without a sensor, and any other system, says it is not installed yet.
func TestNoSensorLineByPlatform(t *testing.T) {
	for goos, want := range map[string]string{
		"darwin":  "the macOS sensor is Coming soon: until then Zoyya sees, records and blocks no connection on this Mac",
		"linux":   "the platform sensor is not installed yet: Zoyya cannot see or hold connections until it is",
		"freebsd": "the platform sensor is not installed yet: Zoyya cannot see or hold connections until it is",
	} {
		c := noSensor(goos)
		if c.Name != "sensor" || c.Status != api.CheckNotInstalled || c.Message != want || c.Fix != "" {
			t.Errorf("%s: %+v; want message %q", goos, c, want)
		}
	}
}

func TestDoctorPassesOnAHealthyInstallAndSaysTheSensorIsNotInstalled(t *testing.T) {
	f := newFx(t, fxOpts{rules: "mode = \"ask\"\n", settings: "profile = \"work\"\n"})
	h := start(t, f.config(nil), nil)
	resp := h.mustCall(request("doctor", false))
	d := decodeData[api.DoctorData](t, resp)
	for _, name := range []string{"state folder", "rules file", "settings file", "audit chain", "last good copy"} {
		if c := checkOf(t, d, name); c.Status != api.CheckOK || c.Fix != "" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	sensor := checkOf(t, d, "sensor")
	if want := noSensor(runtime.GOOS); sensor != want {
		t.Errorf("sensor %+v; want %+v", sensor, want)
	}
	if !d.Healthy {
		t.Errorf("a sensor that is not installed yet is not a fault: %+v", d)
	}
	raw, _ := json.Marshal(resp.Data)
	var generic any
	_ = json.Unmarshal(raw, &generic)
	checkSnakeKeys(t, generic)
}

// With a sensor, doctor lists what it found, each line under its own name,
// and a feature it lacks is a fault.
func TestDoctorListsWhatTheSensorFound(t *testing.T) {
	f := newFx(t, fxOpts{})
	cfg := f.config(nil)
	cfg.Sensor = &sensor.Fake{Found: []sensor.Check{
		{Name: "cgroup v2", Status: sensor.OK, Message: "/sys/fs/cgroup is cgroup v2"},
		{Name: "helper bpf_get_current_task", Status: sensor.Fail,
			Message: "program type cgroup_sock_addr lacks helper bpf_get_current_task",
			Fix:     "run a kernel that has the helper"},
	}}
	h := start(t, cfg, nil)
	d := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	if c := checkOf(t, d, "sensor: cgroup v2"); c.Status != api.CheckOK || c.Message != "/sys/fs/cgroup is cgroup v2" {
		t.Errorf("%+v", c)
	}
	c := checkOf(t, d, "sensor: helper bpf_get_current_task")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "cgroup_sock_addr lacks helper bpf_get_current_task") ||
		c.Fix != "run a kernel that has the helper" {
		t.Errorf("%+v", c)
	}
	for _, c := range d.Checks {
		if c.Name == "sensor" {
			t.Errorf("a sensor is wired, yet doctor says %+v", c)
		}
	}
	if d.Healthy {
		t.Error("a missing kernel feature is a fault")
	}
}

// A finding of the sensor about a part that comes later is shown as not
// installed, with no fix, and is not a fault.
func TestDoctorShowsASensorPartThatComesLaterAsNotInstalled(t *testing.T) {
	f := newFx(t, fxOpts{})
	cfg := f.config(nil)
	cfg.Sensor = &sensor.Fake{Found: []sensor.Check{
		{Name: "programs", Status: sensor.OK, Message: "attached"},
		{Name: "hold", Status: sensor.NotInstalled, Message: "connections are not held yet"},
	}}
	h := start(t, cfg, nil)
	d := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	c := checkOf(t, d, "sensor: hold")
	if c.Status != api.CheckNotInstalled || c.Message != "connections are not held yet" || c.Fix != "" {
		t.Errorf("%+v", c)
	}
	if !d.Healthy {
		t.Errorf("a part that comes later is not a fault: %+v", d.Checks)
	}
}

func TestDoctorSaysHowToFixEachFault(t *testing.T) {
	type fault struct {
		name  string
		check string
		cause func(*fx)
		fix   string // what the fix says
		cfg   func(*Config)
	}
	faults := []fault{
		{"the state folder is open to others", "state folder", func(f *fx) {
			if err := os.Chmod(f.paths.State, 0o755); err != nil {
				f.t.Fatal(err)
			}
		}, "chmod 700", nil},
		{"the state folder is open to its group", "state folder", func(f *fx) {
			if err := os.Chmod(f.paths.State, 0o750); err != nil {
				f.t.Fatal(err)
			}
		}, "chmod 700", nil},
		{"the rules file can be written by others", "rules file", func(f *fx) {
			if err := os.Chmod(filepath.Join(f.paths.Dir, config.RulesFile), 0o666); err != nil {
				f.t.Fatal(err)
			}
		}, "chmod 644", nil},
		{"the settings file can be written by others", "settings file", func(f *fx) {
			if err := os.Chmod(filepath.Join(f.paths.Dir, config.SettingsFile), 0o666); err != nil {
				f.t.Fatal(err)
			}
		}, "chmod 644", nil},
		{"the rules file does not parse", "rules file", func(f *fx) {
			f.put(config.RulesFile, "mode = \"nonsense\"\n")
			f.cfg.Reload(context.Background())
		}, "fix the file", nil},
		{"the last good copy is gone", "last good copy", func(f *fx) {
			if err := os.Remove(filepath.Join(f.paths.State, config.LastGoodDir, config.RulesFile)); err != nil {
				f.t.Fatal(err)
			}
		}, "restart zoyyad", nil},
		{"no log is wired", "audit chain", func(*fx) {}, "zoyyad cannot record changes", func(c *Config) { c.Audit = nil; c.LogProblem = errors.New("disk is full") }},
		{"a hand edit has no audit row", "rules file", func(f *fx) {
			f.put(config.RulesFile, "mode = \"silent-deny\"\n")
			f.cfg.Reload(context.Background())
		}, "fix the log first", nil},
	}
	for _, c := range faults {
		t.Run(c.name, func(t *testing.T) {
			o := fxOpts{rules: "mode = \"ask\"\n", settings: "profile = \"work\"\n"}
			if c.name == "a hand edit has no audit row" {
				o.record = func(context.Context, config.Change) error { return errors.New("the log is not open") }
			}
			f := newFx(t, o)
			c.cause(f)
			h := start(t, f.config(c.cfg), nil)
			d := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
			got := checkOf(t, d, c.check)
			if got.Status != api.CheckFail || !strings.Contains(got.Fix, c.fix) {
				t.Fatalf("%+v; want a failed check whose fix says %q", got, c.fix)
			}
			if d.Healthy {
				t.Fatal("healthy with a failed check")
			}
		})
	}
}

func TestDoctorNamesTheRowWhereTheAuditChainBreaks(t *testing.T) {
	f := newFx(t, fxOpts{})
	for range 3 {
		if _, err := f.log.Audit(context.Background(), store.Entry{Who: store.WhoAgent, Account: "1",
			Command: "rule create", Outcome: "NEEDS_PERSON"}); err != nil {
			t.Fatal(err)
		}
	}
	breakChain(t, f.paths.State)
	h := start(t, f.config(nil), nil)
	d := decodeData[api.DoctorData](t, h.mustCall(request("doctor", false)))
	c := checkOf(t, d, "audit chain")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "row 1") || !strings.Contains(c.Fix, "zoyya audit check") {
		t.Fatalf("audit chain %+v", c)
	}
}

// breakChain deletes the first audit row behind the log's back.
func breakChain(t *testing.T, stateDir string) {
	logExec(t, stateDir, "DELETE FROM audit WHERE seq = 1")
}

// dropAudit removes the audit table behind the log's back, so the next row
// cannot be written.
func dropAudit(t *testing.T, stateDir string) { logExec(t, stateDir, "DROP TABLE audit") }

func logExec(t *testing.T, stateDir, stmt string) {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(stateDir, store.FileName), RawQuery: "_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Error(err)
		return
	}
	defer db.Close()
	if _, err := db.Exec(stmt); err != nil {
		t.Error(err)
	}
}

func TestDoctorIsNotServedWithoutAStore(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	wantCode(t, h.mustCall(request("doctor", false)), out.NotBuilt)
	wantCode(t, h.mustCall(request("config get", false)), out.NotBuilt)
}

// Rows the log did not keep are a fault in doctor: a connect happened that
// the record does not hold.
func TestDoctorFailsOnConnectionRowsTheLogDidNotKeep(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	c := checkOf(t, decodeData[api.DoctorData](t, h.mustCall(request("doctor", false))), "log rows")
	if c.Status != api.CheckOK || !strings.Contains(c.Message, "none lost") {
		t.Fatalf("log rows before any drop: %+v", c)
	}
	// A row that comes after the log closed is dropped and counted.
	if err := f.log.Close(); err != nil {
		t.Fatal(err)
	}
	f.log.Observe(store.Connection{})
	c = checkOf(t, decodeData[api.DoctorData](t, h.mustCall(request("doctor", false))), "log rows")
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "1 connection row(s) since zoyyad started are not in the log: 1 dropped") || c.Fix == "" {
		t.Fatalf("log rows after a drop: %+v", c)
	}
}

// Doctor says what the last prune of the log did, and the retention in force.
func TestDoctorShowsTheLastPrune(t *testing.T) {
	f := newFx(t, fxOpts{})
	h := start(t, f.config(nil), nil)
	c := checkOf(t, decodeData[api.DoctorData](t, h.mustCall(request("doctor", false))), "log prune")
	if c.Status != api.CheckOK || !strings.Contains(c.Message, "kept 30d; no prune ran yet") {
		t.Fatalf("log prune before any prune: %+v", c)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.log.RunPrune(ctx, time.Hour, func() time.Duration { return 7 * 24 * time.Hour })
	}()
	deadline := time.Now().Add(10 * time.Second)
	for f.log.LastPrune().At.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("no prune ran")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	c = checkOf(t, decodeData[api.DoctorData](t, h.mustCall(request("doctor", false))), "log prune")
	if c.Status != api.CheckOK || !strings.Contains(c.Message, "kept 7d; the prune at") || !strings.Contains(c.Message, "removed 0 connection(s)") {
		t.Fatalf("log prune after a prune: %+v", c)
	}
}

// A copy from before a migration that zoyyad could not remove is a failed
// line that names it; none left passes.
func TestDoctorSaysACopyIsLeft(t *testing.T) {
	if c := copiesCheck(nil, nil); c.Status != api.CheckOK || c.Message != "no copy from before a migration is left" {
		t.Fatalf("log copies: %+v", c)
	}
	// After a downgrade a copy of this version or a newer one is kept:
	// the line names it, not "no copy".
	if c := copiesCheck([]string{"zoyya.db-v3"}, nil); c.Status != api.CheckOK || !strings.Contains(c.Message, "kept, of this version or a newer one: zoyya.db-v3") {
		t.Fatalf("log copies with a kept copy: %+v", c)
	}
	c := copiesCheck(nil, errors.New("removing zoyya.db-v1: busy"))
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "zoyya.db-v1") || c.Name != "log copies" {
		t.Fatalf("log copies: %+v", c)
	}
}

// A prune skipped for a wrong clock is a failed line that says so.
func TestDoctorSaysAPruneWasSkippedForTheClock(t *testing.T) {
	err := errors.Join(store.ErrClockWrong)
	c := pruneCheck(store.PruneState{At: time.Now(), Err: err}, 30*24*time.Hour)
	if c.Status != api.CheckFail || !strings.HasPrefix(c.Message, "skipped, clock looks wrong") {
		t.Fatalf("log prune: %+v", c)
	}
}

// A size prune of the audit in the last year shows on the prune line, and
// a full audit is a failed line.
func TestDoctorSaysTheAuditWasPrunedForSize(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := pruneCheck(store.PruneState{At: at.Add(time.Hour), SizeAt: at}, 30*24*time.Hour)
	if c.Status != api.CheckOK || !strings.Contains(c.Message, "the audit was last pruned for size at 2026-12-01T00:00:00Z") {
		t.Fatalf("log prune: %+v", c)
	}
	c = pruneCheck(store.PruneState{At: at, SizeAt: at, Result: store.PruneResult{AuditFull: true}}, 30*24*time.Hour)
	if c.Status != api.CheckFail || !strings.Contains(c.Message, "the audit is full") {
		t.Fatalf("log prune when full: %+v", c)
	}
}

// The NOT_BUILT answers the daemon builds at run time name no release:
// a person reads their message and hint. Work not built says Coming soon.
func TestNotBuiltAnswersNameNoRelease(t *testing.T) {
	release := regexp.MustCompile(`v[0-9]+\.[0-9]|later release|comes in v`)
	var answers []*out.Error
	for _, mode := range []string{"ask"} {
		h := start(t, newFx(t, fxOpts{}).config(func(c *Config) { c.Person = &fakePerson{yes: true} }), nil)
		answers = append(answers, h.mustCall(setReq("mode", mode, false)).Error)
	}
	for _, e := range answers {
		if e == nil || e.Code != string(out.NotBuilt) {
			t.Fatalf("want NOT_BUILT, got %+v", e)
		}
		if m := release.FindString(e.Message + " " + e.Hint); m != "" {
			t.Errorf("%q / %q names a release (%q)", e.Message, e.Hint, m)
		}
	}
}

// The second judgement asks for the flag again. A person-tier call judged
// to need no --yes, that needs --yes by the time it is written (a rule it
// removes became protected meanwhile), is refused without it: the person's
// yes at the person check does not stand in for the flag.
func TestTheSecondJudgementAsksForYesAgain(t *testing.T) {
	var calls atomic.Int32
	var ran atomic.Bool
	f := newFx(t, fxOpts{})
	cfg := Config{Ancestors: noAgent, PeerOf: asUID(0), Audit: f.log, Person: &fakePerson{yes: true}}
	h := start(t, cfg, func(s *Server) {
		ev := func(context.Context, Call) (Need, *out.Error) {
			if calls.Add(1) == 1 {
				return Need{Tier: tier.TierPerson, State: "rules.toml abc"}, nil
			}
			return Need{Tier: tier.TierPerson, Yes: tier.TierProtected, State: "rules.toml abc"}, nil
		}
		apply := func(context.Context, Call) (any, *out.Error) { ran.Store(true); return nil, nil }
		if err := s.HandleChange("rule remove", ev, apply); err != nil {
			t.Fatal(err)
		}
	})
	wantCode(t, h.mustCall(request("rule remove", false)), out.ProtectedTarget)
	if ran.Load() || calls.Load() != 2 {
		t.Fatalf("ran %v after %d judgements; want no run after two", ran.Load(), calls.Load())
	}
}
