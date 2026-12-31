// Package account names the person a uid belongs to: a uid inside a range
// of /etc/subuid counts as the login that owns the range.
package account

import (
	"bufio"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ID is the account a uid counts as. One person is one
// account, however many uids the kernel shows for them: a uid inside a
// range of /etc/subuid counts against the login that owns the range. The
// low 32 bits hold a uid; a range whose owner has no entry in /etc/passwd is
// its own account, keyed by its start with bit 32 set.
type ID uint64

const RangeBit ID = 1 << 32

// Range is one line of /etc/subuid: count uids from start, owned by owner.
type Range struct {
	Owner ID
	Start uint64
	Count uint64
	// Root: root owns the range. Owner is then the range's own account, as
	// for an owner that is not known.
	Root bool
}

// Table maps uids to accounts from /etc/passwd and /etc/subuid. It reads
// them again at most once in reloadAfter, so a range added while zoyyad runs
// counts soon after.
type Table struct {
	passwd, subuid string
	mu             sync.Mutex
	read           time.Time
	ranges         []Range
}

const (
	reloadAfter  = 10 * time.Second
	maxTableSize = 4 << 20 // bytes read of one table
)

// System is the table of /etc/passwd and /etc/subuid.
func System() *Table { return NewTable("/etc/passwd", "/etc/subuid") }

// NewTable is the table of the files passwd and subuid.
func NewTable(passwd, subuid string) *Table { return &Table{passwd: passwd, subuid: subuid} }

// Of names the account of uid. Root is always its own account. A table that
// cannot be read gives no ranges: each uid is then its own account, as
// before ranges were known.
func (a *Table) Of(uid uint32, now time.Time) ID {
	if uid == 0 {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reload(now)
	return In(a.ranges, uid)
}

// UID is the user id of the login name in the passwd file as it is now. ok
// is false for a name that is not there, such as one only a directory
// service knows.
func (a *Table) UID(name string) (uid uint32, ok bool) {
	f, err := os.Open(a.passwd)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	uid, ok = ParsePasswd(io.LimitReader(f, maxTableSize))[name]
	return uid, ok
}

// Login is the user id of the login uid counts as: the owner of the range of
// /etc/subuid that holds it, or uid itself outside every range. known is
// false when the owner cannot be told: the range names a login that is not
// in /etc/passwd, or ranges of two owners hold uid. A range of root is known
// and gives uid itself: containers of the system count as nobody's login.
func (a *Table) Login(uid uint32, now time.Time) (login uint32, known bool) {
	if uid == 0 {
		return 0, true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reload(now)
	login, known = uid, true
	found := false
	for _, r := range a.ranges {
		if u := uint64(uid); u < r.Start || u-r.Start >= r.Count {
			continue
		}
		owner := uid
		switch {
		case r.Root:
		case r.Owner&RangeBit != 0:
			return uid, false
		default:
			owner = uint32(r.Owner)
		}
		if found && owner != login {
			return uid, false
		}
		login, found = owner, true
	}
	return login, true
}

// reload reads the ranges again when they are older than reloadAfter. The
// caller holds a.mu.
func (a *Table) reload(now time.Time) {
	if a.read.IsZero() || now.Sub(a.read) >= reloadAfter || now.Before(a.read) {
		a.ranges = Load(a.passwd, a.subuid)
		a.read = now
	}
}

// Ranges are the ranges of the table as read at now, a copy.
func (a *Table) Ranges(now time.Time) []Range {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reload(now)
	return slices.Clone(a.ranges)
}

// In is the account of uid among ranges: the owner of the range that holds
// it, or the uid itself.
func In(ranges []Range, uid uint32) ID {
	for _, r := range ranges {
		if u := uint64(uid); u >= r.Start && u-r.Start < r.Count {
			return r.Owner
		}
	}
	return ID(uid)
}

// Load reads the ranges of subuid, their owners named by passwd.
func Load(passwd, subuid string) []Range {
	names := map[string]uint32{}
	if f, err := os.Open(passwd); err == nil {
		names = ParsePasswd(io.LimitReader(f, maxTableSize))
		_ = f.Close()
	}
	f, err := os.Open(subuid)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return ParseSubuid(io.LimitReader(f, maxTableSize), names)
}

// ParsePasswd maps login names to uids. Lines it cannot read are skipped.
func ParsePasswd(r io.Reader) map[string]uint32 {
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

// ParseSubuid reads the ranges of /etc/subuid ("owner:start:count", the owner
// a login name or a uid). Lines it cannot read are skipped. A range that
// holds uid 0 is skipped: root stays its own account.
func ParseSubuid(r io.Reader, names map[string]uint32) []Range {
	var out []Range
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
		owner := RangeBit | ID(start)
		if uid, ok := names[f[0]]; ok {
			owner = ID(uid)
		} else if uid, err := strconv.ParseUint(f[0], 10, 32); err == nil {
			owner = ID(uid)
		} else if f[0] == "root" {
			owner = 0 // the system's name for user id 0, also when passwd does not say it
		}
		root := owner == 0
		if root {
			// A range never counts as root, so it cannot take root's place.
			owner = RangeBit | ID(start)
		}
		out = append(out, Range{Owner: owner, Start: start, Count: count, Root: root})
	}
	return out
}
