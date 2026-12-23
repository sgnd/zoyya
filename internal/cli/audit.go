package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// authors are the kinds of author --who takes, as zoyyad writes them: the
// names of store.Authors, which the command line does not link (a test
// keeps them equal).
var authors = []string{"person", "agent", "management", "break-glass", "daemon", "file"}

// auditListData is the answer of `audit list`: the rows the oldest first.
type auditListData struct {
	// Accounts says whose rows these are: "all", or "own" when only the
	// caller's account is shown.
	Accounts string         `json:"accounts"`
	Entries  []api.AuditRow `json:"entries"`
	// More says older rows match too, past --limit.
	More bool `json:"more"`
}

// auditArgs reads the flags of `audit list` into the request and the limit.
func (c call) auditArgs(now time.Time) (args api.AuditListArgs, limit int, oe *out.Error) {
	f := c.in.flags
	if w, ok := f["who"]; ok {
		if !slices.Contains(authors, w) {
			return args, 0, out.Usage("--who takes %s", strings.Join(authors, ", "))
		}
		args.Who = w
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
				return args, 0, oe
			}
			*w.to, *w.out = t, t.UTC().Format(time.RFC3339)
		}
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		return args, 0, out.Usage("--until is before --since")
	}
	limit = defaultListLimit
	if v, ok := f["limit"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > maxListLimit {
			return args, 0, out.Usage("--limit takes a whole number from 0 (no limit) to %d", maxListLimit)
		}
		limit = n
	}
	return args, limit, nil
}

// runAuditList lists the rows of the audit the caller may read, the oldest
// first: the newest --limit of them. zoyyad answers a page at a time, the
// newest first, and the command line reads pages below the last row until
// it has them.
func runAuditList(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	args, limit, oe := c.auditArgs(c.env.now())
	if oe != nil {
		return Result{}, oe
	}
	d := auditListData{Entries: []api.AuditRow{}}
	for {
		args.Limit = pageRows
		if limit > 0 {
			args.Limit = min(pageRows, limit-len(d.Entries))
		}
		a := c.ask("audit list", args, false, readTimeout)
		if a.err != nil {
			return Result{}, a.err
		}
		var page api.AuditListData
		if oe := decodeData(a.resp, &page); oe != nil {
			return Result{}, oe
		}
		d.Accounts = page.Accounts
		d.Entries = append(d.Entries, page.Entries...)
		if !page.More || len(page.Entries) == 0 {
			break
		}
		if limit > 0 && len(d.Entries) >= limit {
			d.More = true
			break
		}
		args.Before = page.Entries[len(page.Entries)-1].Seq
	}
	slices.Reverse(d.Entries) // the oldest first, as the log grew
	return Result{Data: d, Text: auditText(d, args, limit)}, nil
}

func auditText(d auditListData, args api.AuditListArgs, limit int) string {
	var b strings.Builder
	switch {
	case len(d.Entries) > 0:
		fmt.Fprintf(&b, "%-6s  %-19s  %-11s  %-7s  %-18s  %-14s  %s\n", "ROW", "TIME", "WHO", "ACCOUNT", "COMMAND", "OUTCOME", "DETAILS")
		for _, r := range d.Entries {
			fmt.Fprintf(&b, "%-6d  %-19s  %-11s  %-7s  %-18s  %-14s  %s\n", r.Seq, localTime(r.At), plain(r.Who),
				plain(r.Account), plain(r.Command), plain(r.Outcome), auditDetails(r))
		}
	case args.Who != "" || args.Since != "" || args.Until != "":
		b.WriteString("No row matches.\n")
	default:
		b.WriteString("No rows yet: zoyyad writes a row for each change and each answer of the person check.\n")
	}
	if d.More {
		fmt.Fprintf(&b, "The newest %d are shown; --limit 0 shows every one.\n", limit)
	}
	if d.Accounts == api.AccountsOwn {
		b.WriteString("Only your account's rows are shown; with sudo, every account's.\n")
	}
	return b.String()
}

// auditDetails is the rest of a row in one line: the row it gives the
// outcome of, the agent, a dry run, the program and the arguments.
func auditDetails(r api.AuditRow) string {
	var parts []string
	if r.Ref != 0 {
		parts = append(parts, "outcome of row "+strconv.FormatInt(r.Ref, 10))
	}
	if r.AgentName != "" {
		parts = append(parts, "agent "+strconv.Quote(r.AgentName))
	}
	if r.DryRun {
		parts = append(parts, "dry run")
	}
	if r.Program != "" {
		parts = append(parts, "program "+strconv.Quote(r.Program))
	}
	parts = append(parts, argsText(r.Args)...)
	return plain(strings.Join(parts, ", "))
}

// argsText is the arguments of a row as name=value, sorted by name. A value
// with a space or a sign in it is quoted.
func argsText(raw json.RawMessage) []string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		if s := string(raw); s != "" && s != "{}" {
			return []string{s}
		}
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		v, ok := m[k].(string)
		if !ok {
			b, _ := json.Marshal(m[k]) // a value json.Unmarshal made: it marshals
			v = string(b)
		}
		if v == "" || strings.ContainsAny(v, " ,=\"") {
			v = strconv.Quote(v)
		}
		parts = append(parts, k+"="+v)
	}
	return parts
}

// runAuditCheck walks the chain of the audit in zoyyad: a whole chain says
// how many rows it holds and where it ends; a chain that does not check
// answers AUDIT_INVALID with the first row that does not.
func runAuditCheck(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	a := c.askIn(context.Background(), "audit check", nil, false, readTimeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.AuditCheckData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	return Result{Data: d, Text: checkText(d)}, nil
}

func checkText(d api.AuditCheckData) string {
	w := kv{width: 5}
	w.b.WriteString("The record of changes checks: no row was changed, removed, moved or put in.\n")
	switch {
	case d.Rows == 0:
		w.line("rows", "0: nothing is recorded yet")
	case d.From.Seq > 0:
		w.line("rows", fmt.Sprintf("%d, rows %d to %d; rows up to %d were pruned", d.Rows, d.From.Seq+1, d.Head.Seq, d.From.Seq))
	default:
		w.line("rows", fmt.Sprintf("%d, rows 1 to %d", d.Rows, d.Head.Seq))
	}
	w.line("head", fmt.Sprintf("row %d, %s", d.Head.Seq, plain(d.Head.Hash)))
	w.line("limit", "the chain has no key and no copy of its end is kept outside the log yet:")
	w.more("it finds a careless edit and a damaged disk, not rows rewritten by root")
	return w.b.String()
}
