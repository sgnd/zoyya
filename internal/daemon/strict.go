package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
	"github.com/sgnd/zoyya/internal/wayin"
)

// setPlan is the plan of one `config set`: the change, and for a change
// into a strict mode what the mode cuts and what stays (nil otherwise).
type setPlan struct {
	change config.SettingChange
	strict *api.StrictData
}

// networkLogins is a warning of every change into a strict mode. Such a
// login is named, not looked for.
const networkLogins = "a login that needs the network (LDAP or Kerberos through sssd, " +
	"SSH keys read from a cloud metadata service, a second factor checked online) fails while its new connections are cut; " +
	"a session already open stays"

// maxRulesNamed bounds the allow rules the hint of a refusal names.
const maxRulesNamed = 3

// strictCheck looks at a change of the mode into silent-deny or block-all,
// and at the confirmation of block-all, before a person is asked for it:
// what the mode cuts and what stays, and how the session of the caller
// reaches this machine. The session is looked at only for a caller who may
// make the change, a person with admin rights: a look reads /proc under the
// writer's lock, and no other account may make it cost that. A session over
// a tunnel this machine keeps by its own outgoing connections is cut at the
// tunnel's next reconnect, so it refuses with LOCKOUT_DENIED:
//
//   - silent-deny while no allow rule lets the tunnel's program reach its
//     peers, naming the rules to add; where some peers could not be read,
//     until a rule lets the program reach anywhere. A move out of block-all
//     lets more through, so it is never refused, only warned about;
//   - the confirmation of block-all, which no rule passes, from a session
//     over such a tunnel or one the look could not read. Setting it is not
//     refused: it goes back by itself after 60 seconds.
//
// Any other session, and a login that needs the network, get warnings
// only. It returns nil, nil for any other change.
func (s *Server) strictCheck(ctx context.Context, snap *config.Snapshot, ch config.SettingChange, id Identity) (*api.StrictData, *out.Error) {
	mode := rules.Mode(ch.New.Text)
	if ch.Key != "mode" || (ch.Same && !ch.Confirm) || (mode != rules.ModeSilentDeny && mode != rules.ModeBlockAll) {
		return nil, nil
	}
	way := wayin.Way{Kind: wayin.Unknown, Why: "this system has no look at sessions"}
	looked := false
	switch {
	case !id.Admin || !mayAskPerson(id.Caller):
		way.Why = "the session is looked at only for a person with admin rights"
	case s.cfg.WayIn != nil:
		way, looked = s.cfg.WayIn(ctx, id.PID), true
	}
	sd := &api.StrictData{Cuts: cutsOf(mode), Stays: staysOf(snap, mode), Session: sessionOf(way),
		Warnings: []string{networkLogins}}
	if mode == rules.ModeBlockAll && ch.Confirm && looked && way.Kind == wayin.Unknown {
		return nil, out.Errf(out.LockoutDenied, "confirm it at the console",
			"zoyyad could not tell how your session reaches this machine (%s), so it cannot rule out a tunnel that "+
				"block-all would cut for good once confirmed; block-all goes back by itself when its 60 seconds end; nothing was changed", way.Why)
	}
	switch way.Kind {
	case wayin.Tunnel:
	case wayin.Unknown:
		sd.Warnings = append(sd.Warnings, "zoyyad could not tell how your session reaches this machine ("+way.Why+
			"): if it comes in over a tunnel this machine dials out, such as WireGuard, Tailscale, cloudflared or a reverse SSH, keep a console at hand")
		if mode == rules.ModeBlockAll && looked {
			sd.Warnings = append(sd.Warnings, "the confirmation of block-all is refused from this session: confirm it at the console")
		}
		return sd, nil
	default:
		return sd, nil
	}
	tunnel := tunnelText(way)
	if mode == rules.ModeBlockAll {
		if ch.Confirm {
			return nil, out.Errf(out.LockoutDenied,
				"confirm it at the console, or from a session that does not come in over this tunnel; "+
					"or let it go back and use silent-deny with an allow rule for the tunnel",
				"your session comes in over %s, which this machine keeps by its own outgoing connections; "+
					"block-all lets no rule through, so once confirmed it would cut the tunnel's next reconnect for good; "+
					"block-all goes back by itself when its 60 seconds end; nothing was changed", tunnel)
		}
		sd.Warnings = append(sd.Warnings, "your session comes in over "+tunnel+
			": block-all cuts its next reconnect and lets no rule through; it goes back by itself after 60 seconds, "+
			"and its confirmation is refused from this session")
		return sd, nil
	}
	missing, checked := tunnelKept(snap, way)
	sd.Session.Kept = checked && len(missing) == 0
	switch {
	case !checked:
		sd.Warnings = append(sd.Warnings, "your session comes in over "+tunnel+
			", and zoyyad could not read where the tunnel connects, so it cannot check that an allow rule keeps it: keep a console at hand")
		return sd, nil
	case len(missing) == 0:
		return sd, nil
	case hostRuleFor(snap, way.Program):
		// A rule by host name is not read here: the tunnel's addresses have
		// no name zoyyad confirmed now. The person's rule is trusted.
		sd.Warnings = append(sd.Warnings, "your session comes in over "+tunnel+
			", and an allow rule that could cover it names a host, which zoyyad cannot check here; if it does not cover the tunnel, add: `"+missing[0]+"`")
		return sd, nil
	case ch.Old.Text == string(rules.ModeBlockAll):
		sd.Warnings = append(sd.Warnings, "your session comes in over "+tunnel+
			", and no allow rule lets it reconnect in silent-deny: add `"+missing[0]+"`")
		return sd, nil
	}
	return nil, out.Errf(out.LockoutDenied, addRulesHint(missing),
		"your session comes in over %s, which this machine keeps by its own outgoing connections; "+
			"in silent-deny no allow rule lets it reconnect, so the tunnel's next reconnect would be cut; nothing was changed", tunnel).
		WithSuggestion(missing[0])
}

// addRulesHint names the allow rules to add before silent-deny, at most
// maxRulesNamed of them.
func addRulesHint(missing []string) string {
	named := missing[:min(len(missing), maxRulesNamed)]
	h := "add the allow rule, then set the mode again: `" + named[0] + "`"
	if len(named) > 1 {
		h = "add the allow rules, then set the mode again: `" + strings.Join(named, "`; `") + "`"
	}
	if more := len(missing) - len(named); more > 0 {
		h += fmt.Sprintf("; and %d more for its other peers, or one rule for its program alone", more)
	}
	return h
}

// cutsOf is what mode cuts.
func cutsOf(mode rules.Mode) []string {
	if mode == rules.ModeBlockAll {
		return []string{"every new outgoing connection, also one an allow rule matches"}
	}
	return []string{"every new outgoing connection that no allow rule matches"}
}

// staysOf is what passes in mode, with the switches of snap.
func staysOf(snap *config.Snapshot, mode rules.Mode) []string {
	stays := []string{"connections already open", "incoming connections"}
	if mode == rules.ModeSilentDeny {
		stays = append(stays, "new outgoing connections an allow rule matches")
	}
	if switchOn(snap, "allow-localhost") {
		stays = append(stays, "connections to this machine over loopback (allow-localhost)")
	}
	if switchOn(snap, "allow-dns") {
		stays = append(stays, "DNS to this machine's resolvers (allow-dns)")
	}
	return stays
}

// switchOn reports whether the switch key of snap is on.
func switchOn(snap *config.Snapshot, key string) bool {
	v, ok := snap.Settings().Get(key)
	return ok && v.Text == "on"
}

// sessionOf is w as the answer shows it.
func sessionOf(w wayin.Way) api.SessionData {
	d := api.SessionData{Way: string(w.Kind), Interface: w.Interface, Tunnel: string(w.Via), Program: w.Program,
		PeersUnread: w.Kind == wayin.Tunnel && w.Unread, Why: w.Why}
	if w.Kind != wayin.Local && w.Peer.IsValid() {
		d.From = w.Peer.Addr().String()
	}
	for _, f := range w.Peers {
		d.Peers = append(d.Peers, f.String())
	}
	return d
}

// tunnelText names the tunnel of w in a message.
func tunnelText(w wayin.Way) string {
	prog := "a program zoyyad could not read"
	if w.Program != "" {
		prog = fmt.Sprintf("%q", w.Program)
	}
	switch w.Via {
	case wayin.WireGuard:
		return "the WireGuard interface " + w.Interface
	case wayin.Tun:
		return "the tun device " + w.Interface + " of " + prog
	}
	return "a relay over loopback by " + prog
}

// tunnelKept checks the rules of snap for the tunnel of w as the judge
// reads them in silent-deny: missing are the allow rules to add, one for
// each peer no allow rule lets the tunnel's program reach. Where some peers
// could not be read (w.Unread), only a rule for the program to anywhere is
// known to keep the tunnel, so that rule is the one missing until it is
// there. A loopback peer passes by allow-localhost before any rule, as the
// judge lets it. checked is false when the look read too little to judge:
// a tun device or relay whose program it could not read, a WireGuard
// interface whose endpoints it could not all read.
func tunnelKept(snap *config.Snapshot, w wayin.Way) (missing []string, checked bool) {
	if w.Program == "" && (w.Via != wayin.WireGuard || w.Unread || len(w.Peers) == 0) {
		return nil, false
	}
	// The kernel's WireGuard sends from no program: the sensor joins its
	// flows to none, so only a rule for any program matches them.
	prog := rules.Program{Path: w.Program, NoID: true, Signature: rules.SignatureNone}
	m := snap.Matcher()
	profile, _ := snap.Settings().Get("profile")
	q := rules.Query{Profile: profile.Text, Now: time.Now()}
	if w.Unread || len(w.Peers) == 0 {
		if allows(m, q, rules.Connection{Direction: rules.DirectionOut, Program: prog}) {
			return nil, true
		}
		return []string{allowRule(w.Program, nil)}, true
	}
	localhost := switchOn(snap, "allow-localhost")
	for _, f := range w.Peers {
		if localhost && f.Addr.Addr().IsLoopback() {
			continue
		}
		c := rules.Connection{Direction: rules.DirectionOut, Program: prog, IP: f.Addr.Addr(),
			Port: f.Addr.Port(), Protocol: f.Protocol}
		if !allows(m, q, c) {
			missing = append(missing, allowRule(w.Program, &f))
		}
	}
	return missing, true
}

// allows reports whether a rule of m lets c pass: the judge's verdict in
// silent-deny, where no rule means deny.
func allows(m *rules.Matcher, q rules.Query, c rules.Connection) bool {
	d := m.Match(q, c)
	return d.Matched && d.Verdict == rules.ActionAllow
}

// hostRuleFor reports whether an allow rule in force, switched on, names a
// host and is meant for the tunnel's flows: for a tunnel with a program, a
// rule that names that program; for the kernel's WireGuard (program ""),
// whose flows only a rule for any program matches, a rule for any program.
// A rule by account or identity does not count: whose account the tunnel runs
// as, and what its file holds, is not known here.
func hostRuleFor(snap *config.Snapshot, program string) bool {
	for _, set := range []rules.Set{snap.Local(), snap.ManagedRules()} {
		for _, r := range set.Rules {
			if r.Off || r.Action != rules.ActionAllow || r.Host == "" || r.Group != "" || r.Via != "" || r.Account != "" || r.Identity != "" {
				continue
			}
			anyProgram := r.Program == "" || r.Program == "*"
			if (program == "" && anyProgram) || (program != "" && r.Program == program) {
				return true
			}
		}
	}
	return false
}

// allowRule is the command that allows program to reach f: the program
// alone when f is nil, any program when program is "" (the kernel's
// WireGuard).
func allowRule(program string, f *wayin.Flow) string {
	cmd := "sudo zoyya rule create"
	if program != "" {
		cmd += " --program " + shellQuote(program)
	}
	if f != nil {
		proto := "udp"
		if f.Protocol == wayin.TCP {
			proto = "tcp"
		}
		cmd += fmt.Sprintf(" --ip %s --port %d --protocol %s", shellQuote(f.Addr.Addr().String()), f.Addr.Port(), proto)
	}
	return cmd + " --action allow"
}
