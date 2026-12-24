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

// The safety line of config set lists no mode but silent-allow as a change an
// agent may make, and says the modes and keys not built answer NOT_BUILT.
func TestConfigSetSafetyLineDoesNotOfferModesNotBuilt(t *testing.T) {
	line := safetyLine(tier.Key{Scope: "config", Verb: "set"})
	if strings.Contains(line, "stricter mode") {
		t.Errorf("safety line offers a stricter mode: %q", line)
	}
	if !strings.Contains(line, "NOT_BUILT: Coming soon") {
		t.Errorf("safety line does not say what is not built: %q", line)
	}
	for _, k := range []string{"allow-*", "ask-scope", "dns.*", "make-rules", "unknown-network"} {
		if !strings.Contains(line, k) {
			t.Errorf("safety line does not name %s", k)
		}
	}
}
