package managed

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/rules"
)

// StateFile is the managed state in zoyya's state folder: root-owned, mode
// 0600. Once a device is linked, this file, not a policy place, says that it
// is managed and what it holds.
const StateFile = "managed.json"

// maxStateBytes bounds the state file: a held policy and its keys.
const maxStateBytes = 2 * MaxPolicyBytes

// maxSkew is how far in the future of the device clock an issued-at may
// be. A later one would move the floor ahead of the clock.
const maxSkew = 10 * time.Minute

// clock is the device clock; tests replace it.
var clock = time.Now

// notFuture refuses a policy issued more than maxSkew after the clock.
func notFuture(p *Policy) error {
	if p.IssuedAt.After(clock().Add(maxSkew)) {
		return invalid("issued at %s, more than %s after this device's clock", p.IssuedAt.Format(time.RFC3339), maxSkew)
	}
	return nil
}

// Device is the managed state of a linked device: the pinned admin keys, the
// held policy and the time floor. A Device is never changed: Apply returns a
// new one.
type Device struct {
	keys   []PublicKey
	policy *Policy
	floor  time.Time
	link   Linked
}

// Linked is what `service management add` chose and what the pulls saw.
// It changes nothing the policy enforces.
type Linked struct {
	Place     Place     `json:"place"`     // where a new policy comes from; "": none, no pull
	Ownership string    `json:"ownership"` // OwnershipCompany or OwnershipPersonal
	At        time.Time `json:"at"`        // when the device was linked
	Fetched   time.Time `json:"fetched"`   // the last fetch, good or not; zero: none yet
	Good      time.Time `json:"good"`      // the last fetch that reached the place and gave a file that checks
	Result    string    `json:"result"`    // what the last fetch did, in plain words
}

// The owners of a device, for --ownership.
const (
	OwnershipCompany  = "company"
	OwnershipPersonal = "personal"
)

// WithLink returns d with l; d does not change.
func (d *Device) WithLink(l Linked) *Device {
	next := *d
	next.link = l
	return &next
}

// Linked is what `service management add` chose and what the pulls saw.
func (d *Device) Linked() Linked { return d.link }

// Link starts management with a policy and the admin keys to pin, at least
// MinKeys of them. The policy must check against those keys; its version
// and issued-at become the floor that later policies must pass.
func Link(policy []byte, keys []PublicKey) (*Device, error) {
	if len(keys) < MinKeys || len(keys) > MaxKeys {
		return nil, invalid("a device pins %d to %d admin keys, not %d", MinKeys, MaxKeys, len(keys))
	}
	if f := fingerprints(keys); len(slices.Compact(f)) != len(keys) {
		return nil, invalid("an admin key is given twice")
	}
	p, err := Parse(policy)
	if err != nil {
		return nil, err
	}
	if err := p.Check(keys); err != nil {
		return nil, err
	}
	if err := notFuture(p); err != nil {
		return nil, err
	}
	d := &Device{keys: slices.Clone(keys), policy: p, floor: p.IssuedAt,
		link: Linked{Ownership: OwnershipCompany, At: clock().UTC()}}
	if p.Keys != nil {
		d.keys = slices.Clone(p.Keys)
	}
	return d, nil
}

// Apply checks a new policy against d and returns the device with it held.
// d does not change, so a refused policy leaves the held one in force.
//
//   - MANAGED_INVALID: the file does not parse or bound, or its signatures do
//     not check against the pinned keys (two of them and one of the new set
//     for a key-set change), or its issued-at is more than maxSkew after
//     the device clock.
//   - MANAGED_OUTDATED: its version is not higher than the held one, or its
//     issued-at is before the time floor.
func (d *Device) Apply(data []byte) (*Device, error) {
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := p.Check(d.keys); err != nil {
		return nil, err
	}
	if err := notFuture(p); err != nil {
		return nil, err
	}
	if p.Version <= d.policy.Version {
		return nil, outdated("version %d is not higher than the held version %d", p.Version, d.policy.Version)
	}
	if p.IssuedAt.Before(d.floor) {
		return nil, outdated("issued at %s, before the newest time this device has seen, %s",
			p.IssuedAt.Format(time.RFC3339), d.floor.Format(time.RFC3339))
	}
	next := &Device{keys: d.keys, policy: p, floor: d.floor, link: d.link}
	if p.IssuedAt.After(next.floor) {
		next.floor = p.IssuedAt
	}
	if p.Keys != nil {
		next.keys = slices.Clone(p.Keys)
	}
	return next, nil
}

// Policy is the held policy.
func (d *Device) Policy() *Policy { return d.policy }

// Keys are the pinned admin keys.
func (d *Device) Keys() []PublicKey { return slices.Clone(d.keys) }

// Floor is the newest issued-at the device has seen. A clock before it is
// not trusted.
func (d *Device) Floor() time.Time { return d.floor }

// Expired reports whether the held policy is past its policy-max-age at
// now. A clock earlier than the floor counts as expired, whatever the
// limit: no end time trusts the clock alone.
func (d *Device) Expired(now time.Time) bool {
	if now.Before(d.floor) {
		return true
	}
	return d.policy.MaxAge > 0 && now.Sub(d.policy.IssuedAt) > d.policy.MaxAge
}

// Managed is the managed tier of the held policy, for the config store,
// which lays it over the person's rules and settings.
func (d *Device) Managed() config.Managed {
	set := rules.Set{Mode: d.policy.Rules.Mode, Rules: slices.Clone(d.policy.Rules.Rules)}
	return config.Managed{Rules: set, Settings: maps.Clone(d.policy.Settings)}
}

// stateJSON is the state file.
type stateJSON struct {
	Keys   []string  `json:"keys"`
	Policy string    `json:"policy"` // the held signed file, as read
	Floor  time.Time `json:"floor"`
	Link   Linked    `json:"link"`
}

// Save writes d to dir/StateFile, mode 0600, after the trust check of dir.
func Save(dir string, owner uint32, d *Device) error {
	s := stateJSON{Policy: string(d.policy.raw), Floor: d.floor.UTC(), Link: d.link}
	for _, k := range d.keys {
		s.Keys = append(s.Keys, k.String())
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return config.WritePrivate(dir, StateFile, b, owner)
}

// Load reads dir/StateFile. A missing file gives an error matching
// os.ErrNotExist: the device is not managed. The held policy is read and
// bounded again; it is not checked against the pinned keys, which a later
// policy may have replaced.
func Load(dir string, owner uint32) (*Device, error) {
	b, err := config.ReadPrivate(dir, StateFile, maxStateBytes, owner)
	if err != nil {
		return nil, err
	}
	var s stateJSON
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", StateFile, err)
	}
	if len(s.Keys) < MinKeys || len(s.Keys) > MaxKeys {
		return nil, fmt.Errorf("%s: %d pinned keys, want %d to %d", StateFile, len(s.Keys), MinKeys, MaxKeys)
	}
	d := &Device{floor: s.Floor.UTC(), link: s.Link}
	for i, t := range s.Keys {
		k, err := ParsePublicKey(t)
		if err != nil {
			return nil, fmt.Errorf("%s: key %d: %w", StateFile, i+1, err)
		}
		d.keys = append(d.keys, k)
	}
	if f := fingerprints(d.keys); len(slices.Compact(f)) != len(d.keys) {
		return nil, fmt.Errorf("%s: a pinned key is listed twice", StateFile)
	}
	if d.policy, err = Parse([]byte(s.Policy)); err != nil {
		return nil, fmt.Errorf("%s: the held policy: %w", StateFile, err)
	}
	if o := d.link.Ownership; o != OwnershipCompany && o != OwnershipPersonal {
		return nil, fmt.Errorf("%s: ownership %.20q is neither company nor personal", StateFile, o)
	}
	if d.policy.IssuedAt.After(d.floor) {
		return nil, fmt.Errorf("%s: the held policy is newer than the floor", StateFile)
	}
	return d, nil
}

// Remove deletes dir/StateFile, after the trust check of dir: the device is
// no longer managed. A missing file gives an error matching os.ErrNotExist.
func Remove(dir string, owner uint32) error {
	if _, err := config.ReadPrivate(dir, StateFile, maxStateBytes, owner); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, StateFile))
}

// HonestLimit is the limit of management on a device, decided word for
// word: `service management show` and the docs print it.
const HonestLimit = "With a standard user account, the person cannot loosen the company rules. " +
	"With an admin account, the rules are a strong default, not a lock: the person can stop zoyya, " +
	"and this release does not report that to the company."
