package managed

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/rules"
)

func conn(host string) rules.Connection {
	return rules.Connection{
		Direction:    rules.DirectionOut,
		Program:      rules.Program{Path: "/usr/bin/curl", ID: "curl", Signature: rules.SignatureValid, Signer: "Example Corp (ABCDE12345)"},
		ParentsKnown: true,
		Account:      rules.AccountMe,
		Host:         host,
		IP:           netip.MustParseAddr("203.0.113.7"),
		Port:         443,
		Protocol:     rules.ProtocolTCP,
	}
}

// openStore opens a config store over a local rules.toml and config.toml,
// with the managed state in state as its managed tier.
func openStore(t *testing.T, state string) *config.Store {
	t.Helper()
	base := t.TempDir()
	paths := config.Paths{Dir: filepath.Join(base, "etc"), State: filepath.Join(base, "var")}
	for _, d := range []string{paths.Dir, paths.State} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	local := map[string]string{
		config.RulesFile: "mode = \"silent-allow\"\n\n[[rule]]\nhost = \"bad.example\"\naction = \"allow\"\n\n" +
			"[[rule]]\nhost = \"work.example\"\naction = \"deny\"\n",
		config.SettingsFile: "agent-read = \"on\"\nretention = \"10d\"\n",
	}
	for name, s := range local {
		if err := os.WriteFile(filepath.Join(paths.Dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	owner := uint32(os.Getuid())
	s, err := config.New(context.Background(), config.Options{
		Paths: paths, Owner: owner,
		Managed: Source{Dir: state, Owner: owner},
		Record:  func(context.Context, config.Change) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The managed tier beats the local one as spec 7's managed tier says: a
// managed deny is final, a managed allow yields to a local deny, the mode in
// force is the stricter one, and a managed setting is locked.
func TestManagedBeatsLocal(t *testing.T) {
	a, b := newKey(t), newKey(t)
	state, owner := stateDir(t), uint32(os.Getuid())
	d := linked(t, a, b,
		"[settings]\nagent-read = \"off\"",
		"[rules]\nmode = \"silent-deny\"\n\n[[rules.rule]]\nhost = \"bad.example\"\naction = \"deny\"\n\n"+
			"[[rules.rule]]\nhost = \"work.example\"\naction = \"allow\"\n",
	)
	if err := Save(state, owner, d); err != nil {
		t.Fatal(err)
	}
	snap := openStore(t, state).Current()
	q := rules.Query{Now: t0}

	if got := snap.Matcher().Match(q, conn("bad.example")); got.Verdict != rules.ActionDeny || got.Origin != rules.OriginManaged {
		t.Errorf("bad.example: %+v; a managed deny beats a local allow", got)
	}
	if got := snap.Matcher().Match(q, conn("work.example")); got.Verdict != rules.ActionDeny || got.Origin != rules.OriginLocal {
		t.Errorf("work.example: %+v; a local deny still stops a managed allow", got)
	}
	if snap.Mode() != rules.ModeSilentDeny {
		t.Errorf("mode %s; the stricter of silent-allow and silent-deny", snap.Mode())
	}
	settings := snap.Settings()
	if v, _ := settings.Get("agent-read"); v.Text != "off" || !settings.Locked("agent-read") {
		t.Errorf("agent-read %q locked %v", v.Text, settings.Locked("agent-read"))
	}
	if v, _ := settings.Get("retention"); v.Text != "10d" || settings.Locked("retention") {
		t.Errorf("retention %q locked %v; the policy does not set it", v.Text, settings.Locked("retention"))
	}
	_, err := openStore(t, state).WriteRules(context.Background(), snap.ManagedRules(), "")
	if !errors.Is(err, config.ErrManagedLocked) {
		t.Errorf("writing a managed rule locally: err %v", err)
	}
}

func TestSourceWithoutState(t *testing.T) {
	m, err := Source{Dir: stateDir(t), Owner: uint32(os.Getuid())}.Managed(context.Background())
	if err != nil || len(m.Rules.Rules) != 0 || m.Rules.Mode != "" || len(m.Settings) != 0 {
		t.Fatalf("an unlinked device: %+v, %v", m, err)
	}
}

// A state that cannot be read is an error, so the store keeps the managed
// tier in force instead of dropping it.
func TestSourceKeepsTheTierOnABadState(t *testing.T) {
	state := stateDir(t)
	owner := uint32(os.Getuid())
	if err := config.WritePrivate(state, StateFile, []byte("not json"), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := (Source{Dir: state, Owner: owner}).Managed(context.Background()); err == nil {
		t.Fatal("a damaged state gave a managed tier")
	}
}
