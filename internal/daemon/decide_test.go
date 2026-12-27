//go:build linux || darwin

package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/names"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The queue's verdict is the rule that would decide the connection: a
// deny or an ask holds the flow back (ask is not built, so it holds back
// as deny); an allow, a hide, a notify or no rule lets it pass. A program
// that is not proven matches every deny that names a program, and names
// that may be incomplete count as "host unknown": a deny by host matches,
// an allow by host does not.
func TestDecideHoldsBackWhatARuleDenies(t *testing.T) {
	const src = "[[rule]]\nip = \"192.0.2.66\"\naction = \"deny\"\n" +
		"[[rule]]\nip = \"192.0.2.67\"\naction = \"ask\"\n" +
		"[[rule]]\nip = \"192.0.2.68\"\naction = \"hide\"\n" +
		"[[rule]]\nprogram = \"/usr/bin/nc\"\naction = \"deny\"\n" +
		"[[rule]]\nhost = \"bad.example\"\naction = \"deny\"\n" +
		"[[rule]]\nprogram = \"/usr/bin/wget\"\nhost = \"good.example\"\naction = \"allow\"\n" +
		"[[rule]]\nprogram = \"/usr/bin/wget\"\naction = \"deny\"\n"
	o := &Observer{Rules: rulesFrom(t, src)}
	ev := func(path, ip string, whole bool, ns ...sensor.Name) sensor.Event {
		e := sensor.Event{Seen: time.Now(), UID: 1000, IP: netip.MustParseAddr(ip), Port: 443, Protocol: 6,
			NamesWhole: whole, Names: ns}
		if path != "" {
			e.Program = sensor.Program{Path: path, Why: sensor.WhyProven}
		}
		return e
	}
	own := func(h string) sensor.Name { return sensor.Name{Host: h, Own: true} }
	for _, tt := range []struct {
		name string
		ev   sensor.Event
		want sensor.Verdict
	}{
		{"no rule", ev("/usr/bin/curl", "192.0.2.1", true), sensor.Accept},
		{"deny by address", ev("/usr/bin/curl", "192.0.2.66", true), sensor.Drop},
		{"ask holds back", ev("/usr/bin/curl", "192.0.2.67", true), sensor.Drop},
		{"hide decides nothing", ev("/usr/bin/curl", "192.0.2.68", true), sensor.Accept},
		{"deny by program", ev("/usr/bin/nc", "192.0.2.1", true), sensor.Drop},
		{"unknown program, deny by program", ev("", "192.0.2.1", true), sensor.Drop},
		{"deny by host, name given", ev("/usr/bin/curl", "192.0.2.1", true, own("bad.example")), sensor.Drop},
		{"deny by host, names may be incomplete", ev("/usr/bin/curl", "192.0.2.1", false), sensor.Drop},
		{"no name, names whole", ev("/usr/bin/curl", "192.0.2.1", true), sensor.Accept},
		{"allow by host, unconfirmed name", ev("/usr/bin/wget", "192.0.2.1", true, own("good.example")), sensor.Drop},
		{"allow by host, names may be incomplete", ev("/usr/bin/wget", "192.0.2.1", false), sensor.Drop},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := o.Decide(tt.ev).Verdict; got != tt.want {
				t.Errorf("Decide = %v, want %v", got, tt.want)
			}
		})
	}
}

// With no rules loaded the mode decides, and the mode in force lets every
// flow pass.
func TestDecideWithoutRulesAccepts(t *testing.T) {
	o := &Observer{}
	if got := o.Decide(sensor.Event{IP: netip.MustParseAddr("192.0.2.1"), Port: 443, Protocol: 6}).Verdict; got != sensor.Accept {
		t.Fatalf("Decide = %v, want accept", got)
	}
}

// Decide does not wait on the observer's lock past its bound: with the
// lock held elsewhere it still answers in time, by the rules, and counts
// every name as not confirmed (which only tightens).
func TestDecideDoesNotWaitOnABusyObserver(t *testing.T) {
	o := &Observer{Rules: rulesFrom(t, "[[rule]]\nip = \"192.0.2.66\"\naction = \"deny\"\n"),
		Lookups: names.NewPool(tableResolver{})}
	o.mu.Lock()
	defer o.mu.Unlock()
	start := time.Now()
	got := o.Decide(sensor.Event{IP: netip.MustParseAddr("192.0.2.66"), Port: 443, Protocol: 6, NamesWhole: true,
		Names: []sensor.Name{{Host: "a.example", Own: true}}})
	if took := time.Since(start); took > 4*decideLockWait {
		t.Fatalf("Decide took %v with the lock held", took)
	}
	if got.Verdict != sensor.Drop || got.By != byRule || got.RuleNumber != 1 {
		t.Fatalf("Decide = %+v, want the deny rule's drop", got)
	}
}
