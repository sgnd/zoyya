package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// defaultTrafficSince is how far back `connection traffic list` reads
// without --since: one day, in hours.
const defaultTrafficSince = 24 * time.Hour

// trafficData is the answer of `connection traffic list`.
type trafficData struct {
	Accounts string           `json:"accounts"`
	Unit     string           `json:"unit"` // minute, hour or day
	Group    string           `json:"group,omitempty"`
	Rows     []api.TrafficRow `json:"rows"`
	More     bool             `json:"more"` // more rows match, past --limit
}

// trafficArgs reads the flags of `connection traffic list` into the
// request and the limit.
func (c call) trafficArgs(now time.Time) (args api.TrafficListArgs, limit int, oe *out.Error) {
	f := c.in.flags
	switch g := f["group"]; g {
	case "", "program":
		args.Group = g
	default:
		return args, 0, out.Usage("--group takes program")
	}
	since, until := now.Add(-defaultTrafficSince), time.Time{}
	for _, w := range []struct {
		name string
		to   *time.Time
	}{{"since", &since}, {"until", &until}} {
		if v, ok := f[w.name]; ok {
			t, oe := parseWhen(w.name, v, now)
			if oe != nil {
				return args, 0, oe
			}
			*w.to = t
		}
	}
	if !until.IsZero() && until.Before(since) {
		return args, 0, out.Usage("--until is before --since")
	}
	args.Since = since.UTC().Format(time.RFC3339)
	if !until.IsZero() {
		args.Until = until.UTC().Format(time.RFC3339)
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

// runConnectionTraffic lists the bytes the caller's programs sent and
// received, per time unit the oldest first, or with --group program per
// program the most first: at most --limit rows, a page at a time.
func runConnectionTraffic(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	args, limit, oe := c.trafficArgs(c.env.now())
	if oe != nil {
		return Result{}, oe
	}
	d := trafficData{Group: args.Group, Rows: []api.TrafficRow{}}
	for {
		args.Limit = pageRows
		if limit > 0 {
			args.Limit = min(pageRows, limit-len(d.Rows))
		}
		var page api.TrafficListData
		a := c.askIn(context.Background(), "connection traffic list", args, false, readTimeout)
		if a.err != nil {
			return Result{}, a.err
		}
		if oe := decodeData(a.resp, &page); oe != nil {
			return Result{}, oe
		}
		d.Accounts, d.Unit = page.Accounts, page.Unit
		d.Rows = append(d.Rows, page.Rows...)
		args.Offset += len(page.Rows)
		if !page.More || len(page.Rows) == 0 {
			break
		}
		if limit > 0 && len(d.Rows) >= limit {
			d.More = true
			break
		}
	}
	return Result{Data: d, Text: trafficText(d, limit)}, nil
}

// byteSize is n bytes for a person: B, then KiB, MiB, GiB and TiB with one
// decimal.
func byteSize(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	v, unit := float64(n), ""
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		v /= 1024
		unit = u
		if v < 1024 {
			break
		}
	}
	return fmt.Sprintf("%.1f %s", v, unit)
}

// trafficText is the list for a person: a table, then what it leaves out.
func trafficText(d trafficData, limit int) string {
	var b strings.Builder
	if len(d.Rows) == 0 {
		b.WriteString("No traffic in this range: Zoyya counts the bytes of each program once zoyyad runs.\n")
	} else {
		first := "TIME"
		if d.Group != "" {
			first = "PROGRAM"
		}
		fmt.Fprintf(&b, "%10s  %10s  %s\n", "SENT", "RECEIVED", first)
		for _, r := range d.Rows {
			key := plain(r.Program)
			if d.Group == "" {
				key = localTime(r.At)
			}
			fmt.Fprintf(&b, "%10s  %10s  %s\n", byteSize(r.UpBytes), byteSize(r.DownBytes), key)
		}
		fmt.Fprintf(&b, "Bytes per %s, counted from the IP header on.\n", plain(d.Unit))
	}
	if d.More {
		fmt.Fprintf(&b, "The first %d are shown; --limit 0 shows every one.\n", limit)
	}
	if d.Accounts == api.AccountsOwn {
		b.WriteString("Only your account's traffic is shown; with sudo, every account's.\n")
	}
	return b.String()
}
