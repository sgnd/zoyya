package daemon

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// account is the key the limits of the socket count by. One person is one
// account, however many uids the kernel shows for them: a uid inside a
// range of /etc/subuid counts against the login that owns the range. The
// low 32 bits hold a uid; a range whose owner has no entry in /etc/passwd is
// its own account, keyed by its start with bit 32 set.
type account uint64

const rangeBit account = 1 << 32

// subRange is one line of /etc/subuid: count uids from start, owned by owner.
type subRange struct {
	owner account
	start uint64
	count uint64
}

// accounts maps uids to accounts from /etc/passwd and /etc/subuid. It reads
// them again at most once in reloadAfter, so a range added while zoyyad runs
// counts soon after.
type accounts struct {
	passwd, subuid string
	mu             sync.Mutex
	read           time.Time
	ranges         []subRange
}

const (
	reloadAfter  = 10 * time.Second
	maxTableSize = 4 << 20 // bytes read of one table
)

func systemAccounts() *accounts { return &accounts{passwd: "/etc/passwd", subuid: "/etc/subuid"} }

// of names the account of uid. Root is always its own account. A table that
// cannot be read gives no ranges: each uid is then its own account, as
// before ranges were known.
func (a *accounts) of(uid uint32, now time.Time) account {
	if uid == 0 {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.read.IsZero() || now.Sub(a.read) >= reloadAfter || now.Before(a.read) {
		a.ranges = loadRanges(a.passwd, a.subuid)
		a.read = now
	}
	return accountIn(a.ranges, uid)
}

func accountIn(ranges []subRange, uid uint32) account {
	for _, r := range ranges {
		if u := uint64(uid); u >= r.start && u-r.start < r.count {
			return r.owner
		}
	}
	return account(uid)
}

func loadRanges(passwd, subuid string) []subRange {
	names := map[string]uint32{}
	if f, err := os.Open(passwd); err == nil {
		names = parsePasswd(io.LimitReader(f, maxTableSize))
		_ = f.Close()
	}
	f, err := os.Open(subuid)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseSubuid(io.LimitReader(f, maxTableSize), names)
}

// parsePasswd maps login names to uids. Lines it cannot read are skipped.
func parsePasswd(r io.Reader) map[string]uint32 {
	names := map[string]uint32{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 3 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		if uid, err := strconv.ParseUint(f[2], 10, 32); err == nil {
			names[f[0]] = uint32(uid)
		}
	}
	return names
}

// parseSubuid reads the ranges of /etc/subuid ("owner:start:count", the owner
// a login name or a uid). Lines it cannot read are skipped. A range that
// holds uid 0 is skipped: root stays its own account.
func parseSubuid(r io.Reader, names map[string]uint32) []subRange {
	var out []subRange
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if len(f) != 3 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		start, err1 := strconv.ParseUint(f[1], 10, 32)
		count, err2 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || count == 0 || start == 0 {
			continue
		}
		owner := rangeBit | account(start)
		if uid, ok := names[f[0]]; ok {
			owner = account(uid)
		} else if uid, err := strconv.ParseUint(f[0], 10, 32); err == nil {
			owner = account(uid)
		}
		if owner == 0 {
			// A range never counts as root, so it cannot take root's place.
			owner = rangeBit | account(start)
		}
		out = append(out, subRange{owner: owner, start: start, count: count})
	}
	return out
}
