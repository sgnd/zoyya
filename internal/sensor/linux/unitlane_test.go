package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnitPathIsTheCgroupTwoLevelsDown(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"/system.slice/sshd.service", "/system.slice/sshd.service", true},
		{"/system.slice/docker.service/x/y", "/system.slice/docker.service", true},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice", "/user.slice/user-1000.slice", true},
		{"/init.scope", "", false},
		{"/", "", false},
		{"", "", false},
		{"system.slice/a.service", "", false},
		{"/system.slice/../a/b", "/a/b", true},
	} {
		got, ok := unitPath(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("unitPath(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestPersonOfUnitReadsAUserSlice(t *testing.T) {
	for _, c := range []struct {
		in   string
		want uint32
		ok   bool
	}{
		{"/user.slice/user-1000.slice", 1000, true},
		{"/user.slice/user-0.slice", 0, true},
		{"/user.slice/user-x.slice", 0, false},
		{"/user.slice/user-99999999999.slice", 0, false},
		{"/zoyya-test/user-1000.slice", 1000, true},
		{"/user.slice", 0, false},
		{"/user.slice/user-1000.service", 0, false},
	} {
		got, ok := personOfUnit(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("personOfUnit(%q) = %d, %v; want %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// paths is a fake cgroup tree: id to path.
func paths(m map[uint64]string) func(uint64) (string, error) {
	return func(id uint64) (string, error) {
		p, ok := m[id]
		if !ok {
			return "", errors.New("no such cgroup")
		}
		return p, nil
	}
}

// Each root service gets a lane of its own; the leaves of one service
// share it; a setuid-root socket in a person's slice goes to the person's
// lane; a socket with no unit, or one whose cgroup cannot be read, stays
// in root's lane.
func TestRootSocketsGoToTheLaneOfTheirUnit(t *testing.T) {
	u := newUnitLanes(paths(map[uint64]string{
		10: "/system.slice/backup.service",
		11: "/system.slice/sshd.service",
		12: "/system.slice/backup.service/worker",
		13: "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope",
		14: "/init.scope",
	}))
	now := time.Unix(0, 0)
	backup, sshd := u.lane(nil, 10, now), u.lane(nil, 11, now)
	if backup == 0 || sshd == 0 || backup == sshd {
		t.Fatalf("backup %#x, sshd %#x: want two lanes apart from root's", backup, sshd)
	}
	if backup&unitBit == 0 || backup == noUID {
		t.Fatalf("a unit lane %#x lacks unitBit", backup)
	}
	if got := u.lane(nil, 12, now); got != backup {
		t.Fatalf("a leaf of backup.service: lane %#x, want %#x", got, backup)
	}
	if got := u.lane(nil, 13, now); got != 1000 {
		t.Fatalf("a setuid-root socket in user-1000.slice: lane %#x, want the person's 1000", got)
	}
	if got := u.lane(nil, 14, now); got != 0 {
		t.Fatalf("init.scope: lane %#x, want root's 0", got)
	}
	if got := u.lane(nil, 99, now); got != 0 {
		t.Fatalf("an unknown cgroup: lane %#x, want root's 0", got)
	}
}

// The cache of cgroup ids holds at most unitCacheSize, however many
// cgroups come and go.
func TestUnitLaneCacheIsBounded(t *testing.T) {
	calls := 0
	u := newUnitLanes(func(id uint64) (string, error) {
		calls++
		return fmt.Sprintf("/system.slice/s%d.service", id), nil
	})
	now := time.Unix(0, 0)
	for id := range uint64(3 * unitCacheSize) {
		u.lane(nil, id+1, now)
	}
	if len(u.cache) > unitCacheSize {
		t.Fatalf("the cache holds %d, want at most %d", len(u.cache), unitCacheSize)
	}
	before := calls
	u.lane(nil, 3*unitCacheSize, now)
	if calls != before {
		t.Fatal("a cached id was read again")
	}
}

// The cgroup id the table writes into a new flow's conntrack labels comes
// back in the queue's conntrack attributes.
func TestLabelCgroupReadsCTALabels(t *testing.T) {
	status := binary.NativeEndian.AppendUint16(nil, 8)
	status = binary.NativeEndian.AppendUint16(status, 3) // CTA_STATUS
	status = binary.BigEndian.AppendUint32(status, 8)
	labels := binary.NativeEndian.AppendUint16(nil, 20)
	labels = binary.NativeEndian.AppendUint16(labels, ctaLabels)
	labels = binary.NativeEndian.AppendUint64(labels, 0xabcd)
	labels = append(labels, make([]byte, 8)...)
	b := append(status, labels...)
	if got := labelCgroup(b); got != 0xabcd {
		t.Fatalf("cgroup %#x, want 0xabcd", got)
	}
	if got := labelCgroup(status); got != 0 {
		t.Fatalf("no labels: cgroup %#x, want 0", got)
	}
	mixed := append(append([]byte{}, b...)[:len(b)-1], 1)
	if got := labelCgroup(mixed); got != 0 {
		t.Fatalf("labels with other bits set: cgroup %#x, want 0", got)
	}
	if got := labelCgroup(b[:len(b)-1]); got != 0 {
		t.Fatalf("cut labels: cgroup %#x, want 0", got)
	}
}

// A kernel that refuses the conntrack the lanes need says so in the error
// doctor shows; any other error is left as it is.
func TestAConntrackRefusalNamesWhatTheKernelLacks(t *testing.T) {
	err := needConntrack(fmt.Errorf("opening the queue: %w", syscall.EOPNOTSUPP), "CONFIG_X")
	if !strings.Contains(err.Error(), "CONFIG_X") || !errors.Is(err, syscall.EOPNOTSUPP) {
		t.Fatalf("%v", err)
	}
	other := errors.New("other")
	if got := needConntrack(other, "CONFIG_X"); got != other {
		t.Fatalf("%v", got)
	}
	if needConntrack(nil, "CONFIG_X") != nil {
		t.Fatal("nil became an error")
	}
}

// doctor counts root's flows the queue placed in their unit's lane, so a
// run shows whether the labels reached the queue.
func TestDoctorCountsRootsFlowsInTheirUnitsLane(t *testing.T) {
	var s queueStats
	if strings.Contains(s.check().Message, "unit's lane") {
		t.Fatalf("with none: %q", s.check().Message)
	}
	s.count(&s.unitLane)
	s.count(&s.unitLane)
	if m := s.check().Message; !strings.Contains(m, "root's flows in their unit's lane: 2") {
		t.Fatalf("%q", m)
	}
}
