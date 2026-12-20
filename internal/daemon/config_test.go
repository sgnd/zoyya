//go:build linux || darwin

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/out"
)

func TestConfigShowAnswersFromTheStore(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "etc")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, config.RulesFile)
	if err := os.WriteFile(rulesPath, []byte("mode = \"block-all\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rulesPath, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := config.New(context.Background(), config.Options{
		Paths: config.Paths{Dir: dir, State: filepath.Join(base, "state")}, Owner: me(),
		Record: func(context.Context, config.Change) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, Config{Ancestors: noAgent, Store: st}, nil)
	for _, agent := range []bool{false, true} {
		resp := h.mustCall(request("config show", agent))
		if !resp.OK {
			t.Fatalf("agent %v: %+v", agent, resp.Error)
		}
		data, _ := resp.Data.(map[string]any)
		settings, _ := data["settings"].([]any)
		if len(settings) == 0 {
			t.Fatalf("data %v", resp.Data)
		}
		if first, _ := settings[0].(map[string]any); first["key"] != "mode" || first["value"] != "block-all" {
			t.Fatalf("first setting %v; want mode block-all", settings[0])
		}
	}
}

func TestConfigShowIsNotServedWithoutAStore(t *testing.T) {
	h := start(t, Config{Ancestors: noAgent}, nil)
	wantCode(t, h.mustCall(request("config show", false)), out.NotBuilt)
}
