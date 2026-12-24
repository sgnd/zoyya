//go:build linux && privileged

package linux

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/sgnd/zoyya/internal/rules"
	"golang.org/x/sys/unix"
)

// localityCase is one address the locality helper looks up, with what the
// routes of its namespace make it.
type localityCase struct {
	IP   string
	Want rules.Locality
}

var localityCases = []localityCase{
	{"2001:db8:1::5", rules.LocalityLocal},  // a global IPv6 address on the link
	{"2001:db8:2::5", rules.LocalityRemote}, // behind the gateway
	{"192.0.2.7", rules.LocalityLocal},      // on the link
	{"198.51.100.7", rules.LocalityRemote},  // behind the gateway
	{"::ffff:198.51.100.7", rules.LocalityRemote},
	{"192.0.2.1", rules.LocalityLocal}, // the namespace's own address
	{"127.0.0.1", rules.LocalityLocal},
	{"203.0.113.9", rules.LocalityUnknown}, // an unreachable route
}

// localityHelper builds the routes of localityCases in its own network
// namespace and prints the locality Facts gives each address, or why it
// could not build them ("missing").
func localityHelper() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	ip := tool("ip")
	if ip == "" {
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"missing": "no ip program"})
	}
	// A dummy link, or where the kernel has none, one end of a veth pair.
	if out, err := exec.Command(ip, "link", "add", "z0", "type", "dummy").CombinedOutput(); err != nil {
		vout, verr := exec.Command(ip, "link", "add", "z0", "type", "veth", "peer", "name", "z1").CombinedOutput()
		if verr != nil {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"missing": "dummy link: " +
				string(bytes.TrimSpace(out)) + "; veth pair: " + string(bytes.TrimSpace(vout))})
		}
		if out, err := exec.Command(ip, "link", "set", "z1", "up").CombinedOutput(); err != nil {
			return fmt.Errorf("ip link set z1 up: %w: %s", err, bytes.TrimSpace(out))
		}
	}
	for _, args := range [][]string{
		{"link", "set", "z0", "up"},
		{"addr", "add", "192.0.2.1/24", "dev", "z0"},
		{"-6", "addr", "add", "2001:db8:1::1/64", "dev", "z0", "nodad"},
		{"route", "add", "default", "via", "192.0.2.254", "dev", "z0"},
		{"-6", "route", "add", "default", "via", "2001:db8:1::ff", "dev", "z0"},
		{"route", "add", "unreachable", "203.0.113.0/24"},
	} {
		if out, err := exec.Command(ip, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
	}
	f := NewFacts()
	got := map[string]rules.Locality{}
	for _, c := range localityCases {
		got[c.IP] = f.Locality(netip.MustParseAddr(c.IP))
	}
	return json.NewEncoder(os.Stdout).Encode(got)
}

// Facts.Locality reads the routes: an address on a link, IPv6 global
// included, is local; one behind the gateway is remote; an unreachable
// route leaves it unknown. Run in a network namespace of its own.
func TestFactsLocality(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = withMode("locality")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("locality helper: %v", err)
	}
	var missing struct{ Missing string }
	if json.Unmarshal(out, &missing) == nil && missing.Missing != "" {
		skipWithout(t, "dummy", missing.Missing)
	}
	var got map[string]rules.Locality
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("locality helper wrote %q: %v", out, err)
	}
	for _, c := range localityCases {
		if got[c.IP] != c.Want {
			t.Errorf("Locality(%s) = %v, want %v", c.IP, got[c.IP], c.Want)
		}
	}
	if l := NewFacts().Locality(netip.Addr{}); l != rules.LocalityUnknown {
		t.Errorf("Locality of no address = %v", l)
	}
}
