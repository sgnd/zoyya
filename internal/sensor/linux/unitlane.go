package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sgnd/zoyya/internal/account"
)

// Root's packets are split by unit. Every root service runs as uid 0, so
// with one lane for the account of uid 0 one service flooding new flows
// while their joins are slow would fill that lane, and the other root
// services' new flows would be dropped past its share. So a packet of
// uid 0 goes to the lane of its socket's unit: the socket's cgroup at
// unitLevel, the same unit the kernel's flood limit counts (unitExpr).
// A unit that is a person's slice (/user.slice/user-<uid>.slice) is that
// person's: a setuid-root helper a person runs lands in the person's
// lane, not root's. A socket the queue cannot place (gone already, no
// unit, a cgroup it cannot read) stays in root's lane, as before.
const (
	// unitLevel is the cgroup level of a unit: below the root, a slice and
	// then its service, scope or user slice (floodLevel is the same).
	unitLevel = 2
	// unitBit marks a unit's lane, apart from every account.ID and noUID.
	unitBit = uint64(1) << 63
	// unitCacheSize bounds the cgroup ids whose lane is kept; past it the
	// cache starts again from none.
	unitCacheSize = 4096
	// ctaLabels is CTA_LABELS, a conntrack's labels in the queue's
	// conntrack attributes.
	ctaLabels = 22
)

// labelCgroup is the cgroup id the queue's table wrote into the first 8
// bytes of a new flow's conntrack labels (unitLabelExprs), from the
// packet's conntrack attributes ct; 0 when there is none, or when other
// bits are set (a rule of the host's own labelled the flow too).
func labelCgroup(ct []byte) uint64 {
	l := attrBytes(ct, ctaLabels)
	if len(l) < 16 || binary.NativeEndian.Uint64(l[8:]) != 0 {
		return 0
	}
	return binary.NativeEndian.Uint64(l)
}

// needConntrack names what the kernel lacks when it refuses the conntrack
// the root unit lanes need (EOPNOTSUPP): then the queue or its table does
// not load, so a strict mode holds and silent-allow passes every flow, and
// doctor shows this error.
func needConntrack(err error, need string) error {
	if errors.Is(err, syscall.EOPNOTSUPP) {
		return fmt.Errorf("%w: the kernel lacks %s, which the queue's lanes for root's services need", err, need)
	}
	return err
}

// unitPath is the first unitLevel parts of the cgroup path p; false when p
// is not absolute or not that deep.
func unitPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(path.Clean(p), "/"), "/")
	if len(parts) < unitLevel || parts[0] == "" {
		return "", false
	}
	return "/" + strings.Join(parts[:unitLevel], "/"), true
}

// personOfUnit is the uid of a person's slice, a unit named
// user-<uid>.slice (systemd's /user.slice/user-<uid>.slice). Only root makes
// cgroups at unitLevel, so the name is root's word.
func personOfUnit(unit string) (uint32, bool) {
	_, n, ok := strings.Cut(strings.TrimPrefix(unit, "/"), "/")
	if !ok {
		return 0, false
	}
	n, ok = strings.CutPrefix(n, "user-")
	if !ok {
		return 0, false
	}
	n, ok = strings.CutSuffix(n, ".slice")
	if !ok {
		return 0, false
	}
	uid, err := strconv.ParseUint(n, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(uid), true
}

// unitLanes keeps the lane of each cgroup id it was asked for. It is used
// by the queue's reader alone, so it has no lock.
type unitLanes struct {
	path  func(id uint64) (string, error) // the cgroup path of id, below the root
	cache map[uint64]uint64
}

func newUnitLanes(path func(uint64) (string, error)) *unitLanes {
	return &unitLanes{path: path, cache: map[uint64]uint64{}}
}

// lane is the lane of a uid 0 socket in the cgroup id: its unit's, its
// person's, or root's (0).
func (u *unitLanes) lane(accounts *account.Table, id uint64, now time.Time) uint64 {
	if l, ok := u.cache[id]; ok {
		return l
	}
	l := u.laneOf(accounts, id, now)
	if len(u.cache) >= unitCacheSize {
		clear(u.cache)
	}
	u.cache[id] = l
	return l
}

func (u *unitLanes) laneOf(accounts *account.Table, id uint64, now time.Time) uint64 {
	p, err := u.path(id)
	if err != nil {
		return 0
	}
	unit, ok := unitPath(p)
	if !ok {
		return 0
	}
	if uid, ok := personOfUnit(unit); ok {
		return laneOf(accounts, uid, now)
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(unit)) // a hash never fails to write
	return unitBit | h.Sum64()&^unitBit
}

// attrBytes is the value of the first netlink attribute of type typ in b
// (the nested bit ignored); nil when there is none or it is cut.
func attrBytes(b []byte, typ uint16) []byte {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return nil
		}
		if binary.NativeEndian.Uint16(b[2:])&^(1<<15) == typ {
			return b[4:n]
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	return nil
}
