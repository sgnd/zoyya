package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/sensor"
	"github.com/sgnd/zoyya/internal/store"
)

// pageBytes bounds the rows or groups of one answer, as JSON: well inside
// the 16 MiB a client reads, with room for the one row that crosses it.
const pageBytes = 4 << 20

// maxNameBytes bounds a text the caller searches for or names a program by.
const maxNameBytes = store.MaxPath

// The groupings of `connection list`.
const (
	groupProgram = "program"
	groupDomain  = "domain" // the host's registered domain; the address of a row with no host
	groupServer  = "server" // the host; the address of a row with no host
	groupCountry = "country"
)

// connectionReader says whose connections id may read: every account ("")
// or its own. An AI agent, and a caller that may be one, reads only while
// agent-read is on, and only its own connections unless it runs as root;
// a person or a script without admin rights reads its own, or every
// account's when show-other-users is on.
func (s *Server) connectionReader(ctx context.Context, id Identity) (string, *out.Error) {
	settings := config.Settings{} // the defaults, when no store is loaded
	if snap := s.configSnapshot(ctx); snap != nil {
		settings = snap.Settings()
	}
	on := func(key string) bool {
		v, _ := settings.Get(key)
		return v.Text == "on"
	}
	maybeAgent := id.Caller.Kind == caller.Agent || id.Caller.Kind == caller.Unknown
	switch {
	case maybeAgent && !on("agent-read"):
		return "", out.Errf(out.ServiceDenied, "a person can let AI agents read it: `zoyya config set agent-read on`",
			"agent-read is off: an AI agent may not read the connections, and zoyyad cannot rule out that this caller is one")
	case id.Admin:
		return "", nil
	case !maybeAgent && on("show-other-users"):
		return "", nil
	}
	return strconv.FormatUint(uint64(id.UID), 10), nil
}

func accountsWord(account string) string {
	if account == "" {
		return api.AccountsAll
	}
	return api.AccountsOwn
}

// listQuery checks the arguments of `connection list` and makes the query
// of the log from them.
func listQuery(a api.ConnectionListArgs) (store.ConnectionQuery, *out.Error) {
	q := store.ConnectionQuery{Find: a.Find, Focus: a.Focus, Follow: a.Follow, Before: a.Before, After: a.After, Limit: a.Limit}
	for _, w := range []struct {
		name, value string
		to          *time.Time
	}{{"since", a.Since, &q.Since}, {"until", a.Until, &q.Until}} {
		if w.value == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, w.value)
		if err != nil {
			return q, out.Usage("--%s must be a time in RFC 3339 when it reaches zoyyad", w.name)
		}
		*w.to = t
	}
	switch {
	case !q.Since.IsZero() && !q.Until.IsZero() && q.Until.Before(q.Since):
		return q, out.Usage("--until is before --since")
	case a.Direction != "" && a.Direction != store.DirectionOut && a.Direction != store.DirectionIn:
		return q, out.Usage("the direction must be out or in")
	case len(a.Find) > maxNameBytes || len(a.Focus) > maxNameBytes:
		return q, out.Usage("a text to search for is longer than %d bytes", maxNameBytes)
	case a.Limit < 0 || a.Limit > store.MaxConnectionPage:
		return q, out.Usage("the limit of one answer is 1 to %d", store.MaxConnectionPage)
	case a.Before < 0 || a.After < 0 || a.Offset < 0:
		return q, out.Usage("a row id or an offset is negative")
	case a.Follow && a.Before > 0, !a.Follow && a.After > 0:
		return q, out.Usage("a follower goes on above a row, a page below one: not both")
	case a.Group != "" && (a.Follow || a.Before > 0):
		return q, out.Usage("a grouping counts every row at once: it does not follow and has no pages of rows")
	case a.Group == "" && a.Offset > 0:
		return q, out.Usage("an offset skips groups: it needs a grouping")
	}
	q.Direction = a.Direction
	return q, nil
}

// connectionList answers `connection list`: one page of the rows the
// caller may read, the oldest first, or the counts of a grouping.
func (s *Server) connectionList(ctx context.Context, c Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	var a api.ConnectionListArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	switch a.Group {
	case "", groupProgram, groupDomain, groupServer:
	case groupCountry:
		return nil, out.Errf(out.NotBuilt, "group by program, domain or server",
			"zoyya has no data of countries yet: the local database of server locations is not built")
	default:
		return nil, out.Usage("the grouping must be program, domain, server or country")
	}
	q, oe := listQuery(a)
	if oe != nil {
		return nil, oe
	}
	account, oe := s.connectionReader(ctx, c.Identity)
	if oe != nil {
		return nil, oe
	}
	q.Account = account
	if a.HideSelf {
		q.Hide = s.cfg.Self
	}
	d := api.ConnectionListData{Accounts: accountsWord(account), Connections: []api.ConnectionRow{}}
	if a.Group != "" {
		groups, err := s.connectionGroups(ctx, q, a.Group)
		if err != nil {
			return nil, logFailed()
		}
		d.Group = a.Group
		d.Groups, d.More = pageOf(groups, a.Offset, limitOf(a.Limit))
		return d, nil
	}
	page, err := s.cfg.Audit.Connections(ctx, q)
	if err != nil {
		return nil, logFailed()
	}
	rows := make([]api.ConnectionRow, len(page.Rows))
	for i, r := range page.Rows {
		rows[i] = rowData(r)
	}
	rows, cut := withinBytes(rows)
	d.More, d.Last = page.More || cut, page.Last
	if !q.Follow {
		slices.Reverse(rows) // the store read them the newest first
	}
	d.Connections = rows
	return d, nil
}

func limitOf(n int) int {
	if n == 0 {
		return store.MaxConnectionPage
	}
	return n
}

// withinBytes keeps the first items of list whose JSON stays within
// pageBytes, and at least one. cut says items were left out.
func withinBytes[T any](list []T) ([]T, bool) {
	size := 0
	for i, v := range list {
		b, _ := json.Marshal(v) // plain structs of text and numbers: never fails
		size += len(b) + 1
		if size > pageBytes && i > 0 {
			return list[:i], true
		}
	}
	return list, false
}

// pageOf is the page of groups after offset, at most limit of them and
// within pageBytes. more says groups past it are left.
func pageOf(groups []api.ConnectionGroup, offset, limit int) ([]api.ConnectionGroup, bool) {
	if offset >= len(groups) {
		return []api.ConnectionGroup{}, false
	}
	rest := groups[offset:]
	page := rest[:min(limit, len(rest))]
	page, cut := withinBytes(page)
	return page, cut || len(page) < len(rest)
}

// connectionGroups counts the rows q chooses per group, the largest first,
// then by key. A domain is the host's registered domain, by the public
// suffix list built into zoyyad; it sends nothing anywhere.
func (s *Server) connectionGroups(ctx context.Context, q store.ConnectionQuery, by string) ([]api.ConnectionGroup, error) {
	storeBy := store.GroupServer
	if by == groupProgram {
		storeBy = store.GroupProgram
	}
	gs, err := s.cfg.Audit.ConnectionGroups(ctx, q, storeBy)
	if err != nil {
		return nil, err
	}
	merged := map[string]*api.ConnectionGroup{}
	for _, g := range gs {
		key := g.Program
		switch by {
		case groupServer:
			key = cmp.Or(g.Host, g.IP)
		case groupDomain:
			key = cmp.Or(domainOf(g.Host), g.IP)
		}
		m := merged[key]
		if m == nil {
			m = &api.ConnectionGroup{Key: key, FirstSeenAt: g.First, LastSeenAt: g.Last}
			merged[key] = m
		}
		m.Count += g.Count
		m.FirstSeenAt, m.LastSeenAt = min(m.FirstSeenAt, g.First), max(m.LastSeenAt, g.Last)
	}
	out := make([]api.ConnectionGroup, 0, len(merged))
	for _, g := range merged {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b api.ConnectionGroup) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	return out, nil
}

// domainOf is the registered domain of host: the public suffix and one
// label more. A host that is a suffix itself, or a single label, is its own
// domain.
func domainOf(host string) string {
	if host == "" {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// rowData is a row of the log as an answer gives it, with the proof of its
// program in words.
func rowData(r store.ConnectionRow) api.ConnectionRow {
	p := sensor.ParseDisplay(r.Program)
	return api.ConnectionRow{ID: r.ID, SeenAt: r.SeenAt, Account: r.Account, Program: r.Program,
		Proof: p.Proof, Reason: p.Reason, SHA256: r.SHA256, Parents: r.Parents, Direction: r.Direction,
		Host: r.Host, HostSource: r.HostSource, IP: r.IP, Port: r.Port, Protocol: r.Protocol,
		Verdict: r.Verdict, DecidedBy: r.DecidedBy, Mode: r.Mode}
}

// maxChoices is how many programs a name that fits several lists.
const maxChoices = 10

// connectionShow answers `connection show`: one connection by its id, or
// one program by its path or the last part of it, with the counts of the
// program's rows. It reads the log only, and sends nothing anywhere.
func (s *Server) connectionShow(ctx context.Context, c Call) (any, *out.Error) {
	if s.cfg.Audit == nil {
		return nil, notOpen(s.cfg.LogProblem)
	}
	var a api.ConnectionShowArgs
	if oe := decodeArgs(c.Request.Args, &a); oe != nil {
		return nil, oe
	}
	switch {
	case a.Name == "":
		return nil, out.Usage("connection show needs a connection or a program")
	case len(a.Name) > maxNameBytes:
		return nil, out.Usage("the name is longer than %d bytes", maxNameBytes)
	}
	account, oe := s.connectionReader(ctx, c.Identity)
	if oe != nil {
		return nil, oe
	}
	d := api.ConnectionShowData{Accounts: accountsWord(account)}
	path := a.Name
	if id, isID := rowID(a.Name); isID {
		// Another account's row answers as one that is not there, so the
		// answer says nothing of other accounts.
		r, found, err := s.cfg.Audit.Connection(ctx, id, account)
		if err != nil {
			return nil, logFailed()
		}
		if !found {
			return nil, out.Errf(out.ConnectionNotFound, "run `zoyya connection list` to see the connections and their numbers",
				"there is no connection %d", id)
		}
		row := rowData(r)
		d.Connection, path = &row, r.Program
	} else {
		paths, err := s.cfg.Audit.ProgramsNamed(ctx, a.Name, account, maxChoices+1)
		if err != nil {
			return nil, logFailed()
		}
		switch {
		case len(paths) == 0:
			// A program started through a link (python3) is recorded under
			// the file the kernel ran (python3.12): the link's name is not
			// a fact zoyya has, so the hint says how to find it.
			return nil, out.Errf(out.ConnectionNotFound, "a program started through a link is listed under the file it runs; "+
				"`zoyya connection list --find` with the name searches every program, `--group program` lists them",
				"no connection of a program named %.64q", a.Name)
		case len(paths) > 1:
			return nil, ambiguous(a.Name, paths)
		}
		path = paths[0]
	}
	st, found, err := s.cfg.Audit.ProgramStats(ctx, path, account)
	switch {
	case err != nil:
		return nil, logFailed()
	case !found:
		// The rows were there a moment ago: retention or the size cap took
		// them in between.
		return nil, out.Errf(out.ConnectionNotFound, "run `zoyya connection list` to see the connections",
			"the connections of %.64q were removed while they were read", path)
	}
	d.Program = programData(path, st)
	return d, nil
}

// rowID reads a NAME that is a connection: digits only, 1 or more.
func rowID(name string) (int64, bool) {
	for _, r := range name {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	id, err := strconv.ParseInt(name, 10, 64)
	return id, err == nil && id > 0
}

// ambiguous is the answer to a name that several programs have: it lists
// them, so the caller names one by its path.
func ambiguous(name string, paths []string) *out.Error {
	shown := paths[:min(len(paths), maxChoices)]
	quoted := make([]string, len(shown))
	for i, p := range shown {
		quoted[i] = strconv.Quote(p)
	}
	hint := "name one by its path: " + strings.Join(quoted, ", ")
	if len(paths) > maxChoices {
		hint += ", and more"
	}
	return out.Errf(out.ProgramInvalid, hint, "%d programs are named %.64q", len(shown), name)
}

func programData(path string, st store.ProgramStats) api.ProgramData {
	p := sensor.ParseDisplay(path)
	d := api.ProgramData{Program: path, Proof: p.Proof, Reason: p.Reason, Name: p.Name,
		Connections: st.Count, FirstSeenAt: st.First, LastSeenAt: st.Last, Accounts: st.Accounts,
		ServerCount: st.Servers, Servers: []api.ServerData{}, Hashes: []api.HashData{}}
	for _, sc := range st.Top {
		d.Servers = append(d.Servers, api.ServerData{Host: sc.Host, IP: sc.IP, Port: sc.Port, Protocol: sc.Protocol,
			Count: sc.Count, LastSeenAt: sc.Last})
	}
	for _, h := range st.Hashes {
		d.Hashes = append(d.Hashes, api.HashData{SHA256: h.SHA256, Count: h.Count})
	}
	newest := rowData(st.Newest)
	d.Newest = &newest
	return d
}
