package linux

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/rules"
)

// syncStanding makes the standing deny maps hold exactly held: it puts each
// entry of held and deletes every other prefix. held is encoded whole
// first, so a selection the maps cannot hold leaves them as they were.
//
// Run calls it with nil, since this build runs silent-allow only, where
// rules.Standing selects nothing: the maps a later build or an older start
// left are emptied before any link of this start attaches, and the hooks
// deny nothing by them.
func syncStanding(m4, m6 *ebpf.Map, held []rules.StandingEntry) error {
	want, err := encodeStanding(held)
	if err != nil {
		return err
	}
	if err := syncMap(m4, want.v4); err != nil {
		return fmt.Errorf("writing the IPv4 standing deny map: %w", err)
	}
	if err := syncMap(m6, want.v6); err != nil {
		return fmt.Errorf("writing the IPv6 standing deny map: %w", err)
	}
	return nil
}

// syncMap deletes the keys of m that want lacks, then puts want.
func syncMap[K comparable](m *ebpf.Map, want map[K]standingValue) error {
	var (
		key   K
		stale []K
		v     standingValue
	)
	it := m.Iterate()
	for it.Next(&key, &v) {
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range stale {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	for k, v := range want {
		if err := m.Put(k, v); err != nil {
			return err
		}
	}
	return nil
}
