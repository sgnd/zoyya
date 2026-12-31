package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// The bounds of `connection list`.
const (
	// defaultListLimit is the rows or groups shown when --limit is not given.
	defaultListLimit = 100
	// pageRows is the most rows or groups one answer of zoyyad holds.
	pageRows = 10000
	// maxListLimit bounds --limit; 0 means no limit.
	maxListLimit = 100_000_000
	// deniedGroup is the grouping of --denied alone.
	deniedGroup = "program-server"
	// followEvery is how often a follower asks zoyyad for new rows once it
	// has read every row there was.
	followEvery = time.Second
)

// listData is the answer of `connection list`.
type listData struct {
	// Accounts says whose connections these are: "all", or "own" when only
	// the caller's account is shown.
	Accounts    string              `json:"accounts"`
	Connections []api.ConnectionRow `json:"connections"`
	// More says older rows match too, past --limit.
	More bool `json:"more"`
}

// groupData is the answer of `connection list --group`.
type groupData struct {
	Accounts string                `json:"accounts"`
	Group    string                `json:"group"`
	Groups   []api.ConnectionGroup `json:"groups"`
	More     bool                  `json:"more"` // more groups match, past --limit
	// Credit names the source of the country data; only --group country
	// has it. CC BY 4.0 asks for it where results show.
	Credit string `json:"credit,omitempty"`
}

// The lines a country view ends with.
const (
	countryCredit  = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
	countryMeaning = "A country is where an address is registered or routed, not where a person is."
)

// listArgs reads the flags of `connection list` into the request, the
// limit and whether to follow.
func (c call) listArgs(now time.Time) (args api.ConnectionListArgs, limit int, follow bool, oe *out.Error) {
	f := c.in.flags
	switch g := f["group"]; g {
	case "", "program", "domain", "server", "country":
		args.Group = g
	default:
		return args, 0, false, out.Usage("--group takes program, domain, server or country")
	}
	switch d := f["direction"]; d {
	case "", "any":
	case "outgoing":
		args.Direction = "out"
	case "incoming":
		args.Direction = "in"
	default:
		return args, 0, false, out.Usage("--direction takes outgoing, incoming or any")
	}
	var since, until time.Time
	for _, w := range []struct {
		name string
		to   *time.Time
		out  *string
	}{{"since", &since, &args.Since}, {"until", &until, &args.Until}} {
		if v, ok := f[w.name]; ok {
			t, oe := parseWhen(w.name, v, now)
			if oe != nil {
				return args, 0, false, oe
			}
			*w.to, *w.out = t, t.UTC().Format(time.RFC3339)
		}
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		return args, 0, false, out.Usage("--until is before --since")
	}
	limit = defaultListLimit
	if v, ok := f["limit"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > maxListLimit {
			return args, 0, false, out.Usage("--limit takes a whole number from 0 (no limit) to %d", maxListLimit)
		}
		limit = n
	}
	follow = f["follow"] == "true"
	switch {
	case follow && args.Group != "":
		return args, 0, false, out.Usage("--group counts the connections there are: it does not go with --follow")
	case follow && args.Until != "":
		return args, 0, false, out.Usage("--until ends the list, --follow never does: give one of them")
	}
	args.Find, args.Focus = f["find"], f["focus"]
	args.HideSelf = f["hide-self"] != "false" // on unless turned off
	// What was denied is asked for to see what is blocked, so it is counted
	// per program and server unless the caller names another form.
	args.Denied = f["denied"] == "true"
	if args.Denied && args.Group == "" && !follow {
		args.Group = deniedGroup
	}
	return args, limit, follow, nil
}

// runConnectionList lists the connections the caller may see, the oldest
// first: the newest --limit of them, or with --group their counts. With
// --follow it then prints each new one as zoyyad records it, until Ctrl-C.
func runConnectionList(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	args, limit, follow, oe := c.listArgs(c.env.now())
	if oe != nil {
		return Result{}, oe
	}
	if args.Group != "" {
		return c.listGroups(args, limit)
	}
	d, last, oe := c.newestRows(args, limit)
	if oe != nil {
		return Result{}, oe
	}
	if follow {
		return c.followRows(args, d, last)
	}
	return Result{Data: d, Text: rowsText(d, args, limit)}, nil
}

// newestRows reads the newest limit rows (0: every row), a page at a time,
// and returns them the oldest first, with the highest id in the log.
func (c call) newestRows(args api.ConnectionListArgs, limit int) (listData, int64, *out.Error) {
	var pages [][]api.ConnectionRow
	d := listData{Connections: []api.ConnectionRow{}}
	var last int64
	got := 0
	for {
		args.Limit = pageRows
		if limit > 0 {
			args.Limit = min(pageRows, limit-got)
		}
		page, oe := c.listPage(context.Background(), args)
		if oe != nil {
			return d, 0, oe
		}
		if last == 0 {
			d.Accounts, last = page.Accounts, page.Last
		}
		pages = append(pages, page.Connections)
		got += len(page.Connections)
		if !page.More || len(page.Connections) == 0 {
			break
		}
		if limit > 0 && got >= limit {
			d.More = true
			break
		}
		args.Before = page.Connections[0].ID
	}
	slices.Reverse(pages) // the oldest page first
	for _, p := range pages {
		d.Connections = append(d.Connections, p...)
	}
	return d, last, nil
}

func (c call) listPage(ctx context.Context, args api.ConnectionListArgs) (api.ConnectionListData, *out.Error) {
	var d api.ConnectionListData
	a := c.askIn(ctx, "connection list", args, false, readTimeout)
	if a.err != nil {
		return d, a.err
	}
	if oe := decodeData(a.resp, &d); oe != nil {
		return d, oe
	}
	return d, nil
}

// listGroups reads the groups, a page at a time, the largest first: at
// most limit of them (0: all).
func (c call) listGroups(args api.ConnectionListArgs, limit int) (Result, *out.Error) {
	d := groupData{Group: args.Group, Groups: []api.ConnectionGroup{}}
	if args.Group == "country" {
		d.Credit = countryCredit
	}
	for {
		args.Limit = pageRows
		if limit > 0 {
			args.Limit = min(pageRows, limit-len(d.Groups))
		}
		page, oe := c.listPage(context.Background(), args)
		if oe != nil {
			return Result{}, oe
		}
		d.Accounts = page.Accounts
		d.Groups = append(d.Groups, page.Groups...)
		args.Offset += len(page.Groups)
		if !page.More || len(page.Groups) == 0 {
			break
		}
		if limit > 0 && len(d.Groups) >= limit {
			d.More = true
			break
		}
	}
	return Result{Data: d, Text: groupsText(d, args.Denied, limit)}, nil
}

// followRows prints the rows read so far, then each new one as zoyyad
// records it, until Ctrl-C, a request to stop, or a reader that went away.
// In JSON each row is an envelope of its own, as `service read --follow`
// prints lines.
func (c call) followRows(args api.ConnectionListArgs, first listData, last int64) (Result, *out.Error) {
	ctx, stop := c.env.interrupt()
	defer stop()
	form := output{env: c.env, format: c.format}
	// The rows to come are not known yet, so the column takes its widest.
	width := maxServerWidth
	emitRows := func(rows []api.ConnectionRow) error {
		for _, r := range rows {
			var err error
			if form.json() {
				err = out.Write(c.env.Stdout, out.Envelope{OK: true, Command: c.leaf.Command(), Data: r,
					Meta: out.Meta{Version: c.version}}, false)
			} else {
				_, err = fmt.Fprint(c.env.Stdout, rowLine(r, width))
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	if !form.json() {
		if _, err := fmt.Fprint(c.env.Stdout, rowHeader(width)); err != nil {
			return Result{}, outputClosed()
		}
	}
	if emitRows(first.Connections) != nil {
		return Result{}, outputClosed()
	}
	args.Follow, args.Before, args.After, args.Limit = true, 0, last, pageRows
	wait := time.NewTimer(0)
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return followEnd(first.Accounts), nil
		case <-wait.C:
		}
		page, oe := c.listPage(ctx, args)
		if ctx.Err() != nil {
			return followEnd(first.Accounts), nil
		}
		if oe != nil {
			return Result{}, oe
		}
		if emitRows(page.Connections) != nil {
			return Result{}, outputClosed()
		}
		next := followEvery
		if page.More && len(page.Connections) > 0 {
			args.After, next = page.Connections[len(page.Connections)-1].ID, 0
		} else {
			// The highest id in the log: lower than before only when the
			// log was emptied and its ids began again.
			args.After = page.Last
		}
		wait.Reset(next)
	}
}

// followEnd is the answer at the end of a follow: the rows went out one by
// one, so it holds none.
func followEnd(accounts string) Result {
	return Result{Data: listData{Accounts: accounts, Connections: []api.ConnectionRow{}}}
}

// outputClosed ends a follower whose reader went away.
func outputClosed() *out.Error {
	return out.Errf(out.Cancelled, "", "the output was closed")
}

// localTime is a time of the log as a person reads it: local, to the second.
func localTime(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return plain(at)
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// server is where a connection went: its host, or its address, with the
// port; a host zoyyad has not confirmed says so.
func server(r api.ConnectionRow) string {
	port := strconv.Itoa(r.Port)
	if r.Host == "" {
		if a, err := netip.ParseAddr(r.IP); err == nil && a.Is6() {
			return "[" + plain(r.IP) + "]:" + port
		}
		return plain(r.IP) + ":" + port
	}
	s := plain(r.Host) + ":" + port
	if r.HostSource == "unconfirmed" {
		s += " (unconfirmed)"
	}
	return s
}

func directionWord(d string) string {
	switch d {
	case "out":
		return "outgoing"
	case "in":
		return "incoming"
	}
	return plain(d)
}

// serverWidth is the width of the server column: the widest server of
// rows, at least the heading's. fmt pads by characters, so it counts them,
// not bytes: a host name may be in any script.
func serverWidth(rows []api.ConnectionRow) int {
	w := len("SERVER")
	for _, r := range rows {
		w = max(w, utf8.RuneCountInString(server(r)))
	}
	return min(w, maxServerWidth)
}

// maxServerWidth is the widest the server column of the text table gets.
const maxServerWidth = 60

// fit cuts s to width characters, the last three of them "...", so the
// column after it stays in line. The JSON form keeps the whole text.
func fit(s string, width int) string {
	if utf8.RuneCountInString(s) <= width {
		return s
	}
	r := []rune(s)
	return string(r[:width-3]) + "..."
}

func rowHeader(width int) string {
	return fmt.Sprintf("%-6s  %-19s  %-3s  %-5s  %-*s  %s\n", "ID", "TIME", "DIR", "PROTO", width, "SERVER", "PROGRAM")
}

func rowLine(r api.ConnectionRow, width int) string {
	line := fmt.Sprintf("%-6d  %-19s  %-3s  %-5s  %-*s  %s", r.ID, localTime(r.SeenAt), plain(r.Direction),
		plain(r.Protocol), width, fit(server(r), width), plain(r.Program))
	if by := deniedBy(r); by != "" {
		line += "  [" + by + "]"
	}
	if r.AddressCheck {
		line += "  [address check]"
	}
	return line + "\n"
}

// deniedBy names the rule that denied a row, "" for a row no rule denied.
func deniedBy(r api.ConnectionRow) string {
	if r.Verdict != "deny" || r.DecidedBy != "rule" || r.RuleNumber < 1 {
		return ""
	}
	if r.RuleOrigin == "managed" {
		return "denied by managed rule " + strconv.Itoa(r.RuleNumber)
	}
	return "denied by rule " + strconv.Itoa(r.RuleNumber)
}

// undoText says how to undo the denial of a row: the command that removes
// its rule, after a look at it, since a rule's number moves when a rule
// above it is removed. A managed rule is not the person's to remove.
func undoText(r api.ConnectionRow) string {
	switch {
	case deniedBy(r) == "":
		return ""
	case r.RuleOrigin == "managed":
		return "the rule is set by whoever manages this computer: ask them\n"
	}
	n := strconv.Itoa(r.RuleNumber)
	return "to undo it: `zoyya rule show " + n + "` to check the rule (a number moves when a rule above it is removed), " +
		"then `sudo zoyya rule remove " + n + "`\n"
}

// rowsText is the list for a person: a table, then what it leaves out.
func rowsText(d listData, args api.ConnectionListArgs, limit int) string {
	var b strings.Builder
	if len(d.Connections) == 0 {
		if args.Find != "" || args.Focus != "" || args.Since != "" || args.Until != "" || args.Direction != "" {
			b.WriteString("No connection matches.\n")
			if args.Focus != "" {
				b.WriteString("A program started through a link is listed under the file it runs: --find with its name finds it too.\n")
			}
		} else {
			b.WriteString("No connections yet: Zoyya lists each connection once zoyyad has seen it.\n")
		}
	} else {
		width := serverWidth(d.Connections)
		b.WriteString(rowHeader(width))
		undo := ""
		for _, r := range d.Connections {
			b.WriteString(rowLine(r, width))
			if u := undoText(r); u != "" && r.RuleOrigin != "managed" {
				undo = "To undo a denial: `zoyya rule show N` to check rule N (a number moves when a rule above it is removed), " +
					"then `sudo zoyya rule remove N`.\n"
			}
		}
		b.WriteString(undo)
	}
	if d.More {
		fmt.Fprintf(&b, "The newest %d are shown; --limit 0 shows every one.\n", limit)
	}
	b.WriteString(accountsNote(d.Accounts))
	return b.String()
}

// lastVerdictText is a group's last verdict and what gave it, as "deny by
// rule"; a dash when the daemon sent none.
func lastVerdictText(g api.ConnectionGroup) string {
	if g.LastVerdict == "" {
		return "-"
	}
	return plain(g.LastVerdict) + " by " + plain(g.LastDecidedBy)
}

func accountsNote(accounts string) string {
	if accounts == api.AccountsOwn {
		return "Only your account's connections are shown; with sudo, every account's.\n"
	}
	return ""
}

func groupsText(d groupData, denied bool, limit int) string {
	var b strings.Builder
	switch {
	case len(d.Groups) == 0 && denied:
		b.WriteString("No denied connection matches.\n")
	case len(d.Groups) == 0:
		b.WriteString("No connection matches.\n")
	case d.Group == deniedGroup:
		width := len("SERVER")
		for _, g := range d.Groups {
			width = max(width, utf8.RuneCountInString(plain(g.Server)))
		}
		width = min(width, maxServerWidth)
		fmt.Fprintf(&b, "%11s  %-19s  %-13s  %-7s  %-*s  %s\n", "CONNECTIONS", "LAST SEEN", "LAST VERDICT", "LAST ID", width, "SERVER", "PROGRAM")
		for _, g := range d.Groups {
			fmt.Fprintf(&b, "%11d  %-19s  %-13s  %-7d  %-*s  %s\n", g.Count, localTime(g.LastSeenAt), lastVerdictText(g), g.LastID,
				width, fit(plain(g.Server), width), plain(g.Program))
		}
		b.WriteString("`zoyya connection show ID` with a last ID says what denied it.\n")
	default:
		fmt.Fprintf(&b, "%11s  %-19s  %-13s  %s\n", "CONNECTIONS", "LAST SEEN", "LAST VERDICT", strings.ToUpper(d.Group))
		for _, g := range d.Groups {
			fmt.Fprintf(&b, "%11d  %-19s  %-13s  %s\n", g.Count, localTime(g.LastSeenAt), lastVerdictText(g), plain(g.Key))
		}
	}
	if d.More {
		fmt.Fprintf(&b, "The %d largest are shown; --limit 0 shows every one.\n", limit)
	}
	if d.Credit != "" {
		b.WriteString(countryMeaning + "\n" + d.Credit + ".\n")
	}
	b.WriteString(accountsNote(d.Accounts))
	return b.String()
}

// runConnectionShow shows one connection, by its number in `connection
// list`, or one program, by its path or the last part of it: its addresses,
// its names and where they came from, the proof of its program or why
// there is none, its parents, its hash and its counts. zoyya reads its own
// log for it and sends nothing anywhere.
func runConnectionShow(c call) (Result, *out.Error) {
	names, oe := c.names(1, 1, "one connection or program")
	if oe != nil {
		return Result{}, oe
	}
	a := c.ask("connection show", api.ConnectionShowArgs{Name: names[0]}, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ConnectionShowData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: a.resp.Data, Text: showConnectionText(d)}, nil
}

// proofText says in words how far the path of a program was proven.
func proofText(proof, reason string) string {
	switch proof {
	case "proven":
		return "proven: the file at this path is the file the kernel ran"
	case "not_on_host":
		return "not proven: the process showed this path, but on this computer it holds another file, or none"
	case "unknown":
		why := map[string]string{
			"no_exec_record":     "the kernel holds no record of the program the process ran",
			"executable_changed": "the process pointed its executable at another file",
			"exec_since_connect": "the process ran another program after it connected",
			"exec_record_lost":   "a record of what the process ran may have been lost",
			"process_changed":    "the process runs another file than the kernel recorded, or its number is another process's now",
			"not_known":          "the process had ended, or nothing more was recorded",
		}[reason]
		return "unknown: " + cmp.Or(why, plain(reason))
	}
	return plain(proof)
}

// hostText is the host of a row with where the name came from.
func hostText(r api.ConnectionRow) string {
	if r.Host == "" {
		return "none: no DNS answer named this address"
	}
	source := map[string]string{
		"dns":         "confirmed by zoyyad's own lookup",
		"unconfirmed": "from a DNS answer, not confirmed",
		"flow":        "from the connection itself",
	}[r.HostSource]
	return plain(r.Host) + " (" + cmp.Or(source, plain(r.HostSource)) + ")"
}

func parentsText(ps []string) string {
	if len(ps) == 0 {
		return "none recorded"
	}
	shown := make([]string, len(ps))
	for i, p := range ps {
		shown[i] = plain(p)
	}
	return strings.Join(shown, " < ")
}

func showConnectionText(d api.ConnectionShowData) string {
	var b strings.Builder
	if r := d.Connection; r != nil {
		w := kv{width: 9}
		fmt.Fprintf(&w.b, "Connection %d\n", r.ID)
		w.line("time", localTime(r.SeenAt)+" ("+plain(r.SeenAt)+")")
		w.line("account", plain(r.Account))
		w.line("program", plain(r.Program))
		w.line("parents", parentsText(r.Parents))
		w.line("direction", directionWord(r.Direction))
		w.line("protocol", plain(r.Protocol))
		w.line("address", plain(r.IP)+" port "+strconv.Itoa(r.Port))
		w.line("host", hostText(*r))
		if r.AddressCheck {
			w.line("sent", "nothing: the socket closed unused, as glibc does to sort the addresses of a name")
		}
		verdict := plain(r.Verdict) + ", decided by " + plain(r.DecidedBy)
		if by := deniedBy(*r); by != "" {
			verdict = plain(r.Verdict) + ", " + by
		}
		w.line("verdict", verdict+" (mode "+plain(r.Mode)+")")
		if u := undoText(*r); u != "" {
			w.more(strings.TrimSuffix(u, "\n"))
		}
		b.WriteString(w.b.String())
		b.WriteString("\n")
	}
	p := d.Program
	w := kv{width: 11}
	fmt.Fprintf(&w.b, "Program %s\n", plain(p.Program))
	w.line("proof", proofText(p.Proof, p.Reason))
	for i, h := range p.Hashes {
		label := ""
		if i == 0 {
			label = "hash"
		}
		hash := "sha256 " + plain(h.SHA256)
		if h.SHA256 == "" {
			hash = "not hashed (yet)"
		}
		w.line(label, fmt.Sprintf("%s, %d connections", hash, h.Count))
	}
	w.line("connections", fmt.Sprintf("%d, from %s to %s", p.Connections, localTime(p.FirstSeenAt), localTime(p.LastSeenAt)))
	if p.Accounts > 1 || d.Accounts == api.AccountsAll {
		w.line("accounts", strconv.FormatInt(p.Accounts, 10))
	}
	if p.Newest != nil {
		w.line("parents", parentsText(p.Newest.Parents)+" (of the newest connection)")
	}
	w.line("servers", fmt.Sprintf("%d", p.ServerCount))
	b.WriteString(w.b.String())
	if len(p.Servers) > 0 {
		fmt.Fprintf(&b, "  %11s  %-19s  %-5s  %s\n", "CONNECTIONS", "LAST SEEN", "PROTO", "SERVER")
		for _, s := range p.Servers {
			fmt.Fprintf(&b, "  %11d  %-19s  %-5s  %s\n", s.Count, localTime(s.LastSeenAt), plain(s.Protocol), serverOf(s))
		}
		if p.ServerCount > int64(len(p.Servers)) {
			fmt.Fprintf(&b, "  and %d more\n", p.ServerCount-int64(len(p.Servers)))
		}
	}
	b.WriteString(accountsNote(d.Accounts))
	return b.String()
}

func serverOf(s api.ServerData) string {
	return server(api.ConnectionRow{Host: s.Host, IP: s.IP, Port: s.Port, HostSource: "dns"})
}
