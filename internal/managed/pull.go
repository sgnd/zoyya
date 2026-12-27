package managed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

// PullEvery is how often zoyyad pulls the policy of a linked device: daily,
// the default of policy-refresh, which a policy cannot set yet.
const PullEvery = 24 * time.Hour

// StaleAfter is policy-refresh × 7: a device whose last good fetch is older
// fails `service management check`, so a held-back policy is seen.
const StaleAfter = 7 * PullEvery

// FetchFunc reads the policy at a place (Fetcher.Fetch).
type FetchFunc func(context.Context, Place) ([]byte, error)

// Pull fetches the policy at d's place and applies it, at now. It returns the
// device to save, with the fetch recorded in its Linked, whether a new
// policy is held, and the error of a fetch that failed or was refused. On
// every error the held policy stays in force: a source that is down never
// makes the device fail open, and the freshness rule (Stale, Expired)
// decides what is said about it.
func Pull(ctx context.Context, d *Device, fetch FetchFunc, now time.Time) (*Device, bool, error) {
	l := d.link
	l.Fetched = now.UTC()
	if l.Place == "" {
		l.Result = "no policy place"
		return d.WithLink(l), false, unreachable("this device has no policy place")
	}
	data, err := fetch(ctx, l.Place)
	if err != nil {
		l.Result = "kept the held policy: " + errText(err)
		return d.WithLink(l), false, err
	}
	if bytes.Equal(data, d.policy.raw) {
		l.Good, l.Result = l.Fetched, fmt.Sprintf("unchanged: version %d", d.policy.Version)
		return d.WithLink(l), false, nil
	}
	next, err := d.Apply(data)
	if err != nil {
		l.Result = "kept the held policy: " + errText(err)
		return d.WithLink(l), false, err
	}
	l.Good, l.Result = l.Fetched, fmt.Sprintf("applied version %d", next.policy.Version)
	return next.WithLink(l), true, nil
}

// errText is the code and message of err, without its hint.
func errText(err error) string {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe.Code + ": " + oe.Message
	}
	return err.Error()
}

// Stale reports whether the last good fetch (or the link, before one) is
// older than StaleAfter at now. A clock earlier than the floor is stale too:
// no limit trusts the clock alone.
func (d *Device) Stale(now time.Time) bool {
	last := d.link.Good
	if last.IsZero() {
		last = d.link.At
	}
	return now.Before(d.floor) || now.Sub(last) > StaleAfter
}
