package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/tier"
)

// config show marks a stored value that is not in force, and only that one.
func TestShowTextMarksSettingsNotInForce(t *testing.T) {
	text := showText(config.ShowData{Settings: []config.SettingData{
		{Key: "allow-platform", Value: "on", Set: true, NotInForce: true},
		{Key: "agent-read", Value: "off", Set: true},
	}})
	lines := strings.Split(text, "\n")
	if !strings.HasSuffix(lines[0], "set; "+config.NotInForceText) {
		t.Errorf("allow-platform line %q", lines[0])
	}
	if strings.Contains(lines[1], "not in force") {
		t.Errorf("agent-read line %q", lines[1])
	}
}

// status names the stored settings that are not in force.
func TestStatusTextNamesSettingsNotInForce(t *testing.T) {
	text := statusText("dev", api.StatusData{Mode: "silent-allow", FailAction: "open", Profile: "default",
		NotInForce: []string{"allow-platform", "dns.except"}})
	if !strings.Contains(text, "settings allow-platform, dns.except: "+config.NotInForceText) {
		t.Errorf("status:\n%s", text)
	}
}

// The help of every key not built says Coming soon; a built key does not.
func TestHelpOfAKeyNotBuiltSaysComingSoon(t *testing.T) {
	for _, k := range config.Keys() {
		h, _ := config.Help(k.Name)
		soon := strings.Contains(h.About, "Coming soon")
		if soon == config.KeyInForce(k.Name) {
			t.Errorf("%s: about %q, in force %v", k.Name, h.About, config.KeyInForce(k.Name))
		}
	}
}

// The safety line of config set names what an agent may do now (a stricter
// mode, allow-dns or allow-localhost off), that block-all and its
// confirmation need the person, and says the mode and keys not built answer
// NOT_BUILT.
func TestConfigSetSafetyLineNamesTheModesAndWhatIsNotBuilt(t *testing.T) {
	line := safetyLine(tier.Key{Scope: "config", Verb: "set"})
	for _, want := range []string{"a stricter mode", "allow-dns or allow-localhost turned off", "mode block-all and its confirmation",
		"mode ask", "NOT_BUILT: Coming soon", "allow-*", "ask-scope", "dns.*", "make-rules", "unknown-network"} {
		if !strings.Contains(line, want) {
			t.Errorf("safety line does not name %q: %q", want, line)
		}
	}
}
