package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/service"
)

// How long the service commands wait: an install or a start waits for
// zoyyad to say it is ready, a stop for zoyyad to end.
const (
	serviceTimeout = 2 * time.Minute
	stopWait       = 15 * time.Second
)

// manager is the service manager of this system, or PLATFORM_UNSUPPORTED.
func (c call) manager() (*service.Manager, *out.Error) {
	if c.env.Service == nil {
		return nil, out.Errf(out.PlatformUnsupported, "run zoyya's service on Linux; macOS and Windows come later",
			"zoyya's service runs on Linux only for now")
	}
	return c.env.Service, nil
}

// needAdmin refuses a run without admin rights: the command writes files and
// units only root may write. A dry run reads only.
func (c call) needAdmin() *out.Error {
	if c.in.flags["dry-run"] == "true" || (c.env.Admin != nil && c.env.Admin()) {
		return nil
	}
	return out.Errf(out.AdminRequired, "run it again with sudo", "%s needs admin rights", c.leaf.Command())
}

// serviceCtx is the context of one service command.
func serviceCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), serviceTimeout)
}

// runServiceInstall installs zoyyad's service, enables it at boot and starts
// it. It is change tier: it only tightens, and root alone can write the
// files it writes, so the system itself checks its one need, admin rights.
func runServiceInstall(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	m, oe := c.manager()
	if oe != nil {
		return Result{}, oe
	}
	if oe := c.needAdmin(); oe != nil {
		return Result{}, oe
	}
	ctx, cancel := serviceCtx()
	defer cancel()
	res, oe := m.Install(ctx, c.in.flags["dry-run"] == "true")
	if oe != nil {
		return Result{}, oe
	}
	return Result{Data: res, Text: installText(res)}, nil
}

func installText(r service.InstallResult) string {
	var b strings.Builder
	would := ""
	if r.DryRun {
		would = "would "
	}
	for _, p := range r.Wrote {
		fmt.Fprintf(&b, "%swrite %s\n", would, p)
	}
	for _, p := range r.Removed {
		fmt.Fprintf(&b, "%sremove %s (an earlier install from an archive)\n", would, p)
	}
	switch {
	case r.DryRun && r.Restarted:
		b.WriteString("would restart zoyyad on the new files\n")
	case r.DryRun && r.Running:
		b.WriteString("zoyyad runs already: nothing more would change\n")
	case r.DryRun:
		b.WriteString("would enable zoyyad at boot and start it\n")
	case r.Restarted:
		b.WriteString("zoyyad was restarted on the new files\n")
	case r.Running:
		fmt.Fprintf(&b, "zoyyad is installed %s, enabled at boot and running\n", service.Describe(r.Layout))
	}
	if !r.DryRun {
		b.WriteString("next: run `zoyya status` to see the mode, and `zoyya doctor` to check the install\n")
	}
	return b.String()
}

// runServiceStart starts zoyyad. Like install, its one need is admin rights,
// which the system checks.
func runServiceStart(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	m, oe := c.manager()
	if oe != nil {
		return Result{}, oe
	}
	if oe := c.needAdmin(); oe != nil {
		return Result{}, oe
	}
	dry := c.in.flags["dry-run"] == "true"
	ctx, cancel := serviceCtx()
	defer cancel()
	already, oe := m.Start(ctx, dry)
	if oe != nil {
		return Result{}, oe
	}
	data := map[string]any{"running": already || !dry, "started": !already && !dry}
	switch {
	case already:
		return Result{Data: data, Text: "zoyyad runs already\n"}, nil
	case dry:
		data["dry_run"] = true
		return Result{Data: data, Text: "would start zoyyad\n"}, nil
	}
	return Result{Data: data, Text: "zoyyad started\n"}, nil
}

// runServiceStop asks zoyyad to stop itself. It is person tier: zoyyad
// judges it, asks the person check and records it, then exits cleanly, which
// systemd does not restart. When zoyyad does not run, there is nothing to
// stop.
func runServiceStop(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	m, oe := c.manager()
	if oe != nil {
		return Result{}, oe
	}
	dry := c.in.flags["dry-run"] == "true"
	a := c.ask("service stop", nil, dry, changeTimeout)
	if !a.reached() {
		ctx, cancel := serviceCtx()
		defer cancel()
		if m.Layout() == service.None {
			return Result{}, out.Errf(out.ServiceMissing, "run `sudo zoyya service install`", "the zoyya service is not installed")
		}
		if !m.Active(ctx) {
			return Result{Data: map[string]any{"running": false},
				Text: "zoyyad does not run: there is nothing to stop\n"}, nil
		}
		return Result{}, a.err
	}
	if a.err != nil {
		return Result{}, a.err
	}
	if dry {
		return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed,
			Text: "would stop zoyyad\nwould need: " + needText(a.resp.Meta.WouldNeed) + "\n"}, nil
	}
	ctx, cancel := serviceCtx()
	defer cancel()
	if !m.WaitStopped(ctx, stopWait) {
		return Result{}, out.Errf(out.ServiceTimeout, "run `zoyya doctor`; read why with `zoyya service read`",
			"zoyyad said it stops and still runs after %s", stopWait)
	}
	return Result{Data: a.resp.Data, Warnings: a.resp.Meta.Warnings,
		Text: "zoyyad stopped; it starts again with `sudo zoyya service start`, and at the next boot\n"}, nil
}

func needText(need []string) string {
	if len(need) == 0 {
		return "nothing more"
	}
	return plainJoin(need)
}

// runServiceUninstall asks zoyyad to record the uninstall, which is person
// tier, then removes the service and, without --keep-data, the data. zoyyad
// must run to confirm it: no other way past the person check exists.
func runServiceUninstall(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	m, oe := c.manager()
	if oe != nil {
		return Result{}, oe
	}
	if m.Layout() == service.None {
		return Result{}, out.Errf(out.ServiceMissing, "", "the zoyya service is not installed")
	}
	keep := c.in.flags["keep-data"] == "true"
	dry := c.in.flags["dry-run"] == "true"
	a := c.ask("service uninstall", map[string]bool{"keep_data": keep}, dry, changeTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	if dry {
		text := "would stop zoyyad, detach its eBPF programs (" + service.PinFolder + ") and remove its service"
		if !keep {
			text += ", and delete its rules, settings and log (" + strings.Join(service.DataFolders, ", ") + ")"
		}
		return Result{Data: a.resp.Data, WouldNeed: a.resp.Meta.WouldNeed,
			Text: text + "\nwould need: " + needText(a.resp.Meta.WouldNeed) + "\n"}, nil
	}
	var d api.ServiceData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	if d.Action != "uninstall" || d.KeepData != keep {
		return Result{}, out.Errf(out.ServiceDenied, "run `zoyya doctor`; zoyya and zoyyad may not match",
			"zoyyad confirmed another uninstall than the one asked for; nothing was removed")
	}
	ctx, cancel := serviceCtx()
	defer cancel()
	res, oe := m.Uninstall(ctx, keep)
	if oe != nil {
		return Result{Data: res}, oe
	}
	var b strings.Builder
	for _, p := range res.Removed {
		fmt.Fprintf(&b, "removed %s\n", p)
	}
	b.WriteString("zoyyad is stopped and off the boot\n")
	if res.Package != "" {
		fmt.Fprintf(&b, "to remove the program too, run: %s\n", res.Package)
	}
	return Result{Data: res, Text: b.String()}, nil
}

// readData is the answer of `service read`.
type readData struct {
	Lines []service.Line `json:"lines"`
}

// runServiceRead shows zoyyad's own log: daemon events, never connections.
// With --follow it prints new lines as they come, until Ctrl-C.
func runServiceRead(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	m, oe := c.manager()
	if oe != nil {
		return Result{}, oe
	}
	if c.in.flags["debug"] != "" {
		return Result{}, out.Errf(out.NotBuilt, "run `zoyya service read` without --debug",
			"--debug: Coming soon")
	}
	now := c.env.now()
	var o service.ReadOptions
	for _, f := range []struct {
		name string
		to   *time.Time
	}{{"since", &o.Since}, {"until", &o.Until}} {
		if v, ok := c.in.flags[f.name]; ok {
			t, oe := parseWhen(f.name, v, now)
			if oe != nil {
				return Result{}, oe
			}
			*f.to = t
		}
	}
	if !o.Since.IsZero() && !o.Until.IsZero() && o.Until.Before(o.Since) {
		return Result{}, out.Usage("--until is before --since")
	}
	o.Follow = c.in.flags["follow"] == "true"
	o2 := output{env: c.env, format: c.format}
	if o.Follow {
		return c.follow(m, o, o2)
	}
	lines := []service.Line{}
	err := m.Read(context.Background(), o, func(l service.Line) error {
		lines = append(lines, l)
		return nil
	})
	if err != nil {
		return Result{}, readFailed(err)
	}
	var text strings.Builder
	for _, l := range lines {
		text.WriteString(lineText(l))
	}
	res := Result{Data: readData{Lines: lines}, Text: text.String()}
	if len(lines) == 0 && (c.env.Admin == nil || !c.env.Admin()) {
		res.Warnings = []string{"no line was read: zoyyad's log is for root and the groups systemd-journal and adm; run it with sudo"}
	}
	if len(lines) >= service.MaxLines {
		res.Warnings = append(res.Warnings, fmt.Sprintf("only the newest %d lines are shown: narrow it with --since and --until", service.MaxLines))
	}
	return res, nil
}

// follow prints each line as it comes: a line of text, or one envelope per
// line in JSON.
func (c call) follow(m *service.Manager, o service.ReadOptions, form output) (Result, *out.Error) {
	err := m.Read(context.Background(), o, func(l service.Line) error {
		if form.json() {
			return out.Write(c.env.Stdout, out.Envelope{OK: true, Command: c.leaf.Command(), Data: l,
				Meta: out.Meta{Version: c.version}}, false)
		}
		_, err := fmt.Fprint(c.env.Stdout, lineText(l))
		return err
	})
	if err != nil {
		return Result{}, readFailed(err)
	}
	return Result{Data: readData{Lines: []service.Line{}}}, nil
}

func lineText(l service.Line) string { return plain(l.At) + "  " + plain(l.Message) + "\n" }

func readFailed(err error) *out.Error {
	return out.Errf(out.ServiceDenied, "run it with sudo; `zoyya doctor` checks the install",
		"zoyyad's log cannot be read: %s", plain(err.Error()))
}
