package linux

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/sensor"
)

// fakeProc is one process of fakeProcs: its stat, and its executable as
// /proc shows it (no executable: a kernel thread).
type fakeProc struct {
	stat sensor.Stat
	exe  *sensor.Exe
}

// fakeProcs is /proc and the host's files as tables.
type fakeProcs struct {
	procs map[uint32]fakeProc
	files map[string]sensor.FileID
	// statErr answers Stat for these PIDs with an error that is not "gone".
	statErr map[uint32]bool
	// hashes are the hashes Hash knows, by file.
	hashes map[sensor.FileID]string
	proofs *sensor.Proofs // nil keeps none
}

func (p fakeProcs) Hash(_ uint32, exe sensor.Exe) string { return p.hashes[exe.File] }
func (p fakeProcs) Proofs() *sensor.Proofs               { return p.proofs }

func (p fakeProcs) PIDs() ([]uint32, error) {
	var pids []uint32
	for pid := range p.procs {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	return pids, nil
}

func (p fakeProcs) Stat(pid uint32) (sensor.Stat, error) {
	if p.statErr[pid] {
		return sensor.Stat{}, errors.New("permission denied")
	}
	pr, ok := p.procs[pid]
	if !ok {
		return sensor.Stat{}, fs.ErrNotExist
	}
	return pr.stat, nil
}

func (p fakeProcs) Exe(pid uint32) (sensor.Exe, error) {
	pr, ok := p.procs[pid]
	if !ok || pr.exe == nil {
		return sensor.Exe{}, fs.ErrNotExist
	}
	return *pr.exe, nil
}

func (p fakeProcs) LookUp(path string) (sensor.HostFile, error) {
	f, err := p.InRoot(path)
	return sensor.HostFile{File: f}, err
}

func (p fakeProcs) InRoot(path string) (sensor.FileID, error) {
	f, ok := p.files[path]
	if !ok {
		return sensor.FileID{}, fs.ErrNotExist
	}
	return f, nil
}

// fakeTable is the exec map as a Go map. full makes Add fail as a full map
// does.
type fakeTable struct {
	entries   map[execKey]execEntry
	full      bool
	recounted int
}

func (t *fakeTable) Add(k execKey, v execEntry) error {
	if _, ok := t.entries[k]; ok {
		return nil
	}
	if t.full {
		return errors.New("argument list too long")
	}
	t.entries[k] = v
	return nil
}

func (t *fakeTable) Keys() ([]execKey, error) {
	var keys []execKey
	for k := range t.entries {
		keys = append(keys, k)
	}
	return keys, nil
}

func (t *fakeTable) Delete(k execKey) error {
	delete(t.entries, k)
	return nil
}

func (t *fakeTable) RecountAccounts() error {
	t.recounted++
	return nil
}

func exeAt(path string, f sensor.FileID, ticks uint64) *sensor.Exe {
	return &sensor.Exe{Link: path, File: f, StartTicks: ticks}
}

var (
	initFile = sensor.FileID{Dev: 0x801, Ino: 10}
	bashFile = sensor.FileID{Dev: 0x801, Ino: 20}
	curlID   = sensor.FileID{Dev: 0x801, Ino: 30}
)

// The seed writes an exec entry in the kernel's encoding for each process
// that runs a file, skips kernel threads and processes that changed between
// its reads, and records each in the lineage: the first process as the
// top, the others with a parent that is not known.
func TestSeed(t *testing.T) {
	p := fakeProcs{
		procs: map[uint32]fakeProc{
			1:   {sensor.Stat{Comm: "systemd", PPID: 0, StartTicks: 2}, exeAt("/usr/lib/systemd/systemd", initFile, 2)},
			2:   {sensor.Stat{Comm: "kthreadd", PPID: 0, StartTicks: 2}, nil},
			300: {sensor.Stat{Comm: "bash", PPID: 1, StartTicks: 500}, exeAt("/usr/bin/bash", bashFile, 500)},
			// The PID was used again between the reads of the stat and the
			// executable: another start.
			400: {sensor.Stat{Comm: "curl", PPID: 300, StartTicks: 600}, exeAt("/usr/bin/curl", curlID, 601)},
		},
		files: map[string]sensor.FileID{"/usr/lib/systemd/systemd": initFile, "/usr/bin/bash": bashFile, "/usr/bin/curl": curlID},
	}
	table := &fakeTable{entries: map[execKey]execEntry{}}
	l := sensor.NewLineage(16)
	missed, err := seed(p, table, l, true)
	if err != nil || missed != 0 {
		t.Fatalf("seed: %d missed, %v", missed, err)
	}
	want := map[execKey]execEntry{
		{Start: 2, Tgid: 1}:     {ExeIno: 10, ExeDev: 8<<20 | 1},
		{Start: 500, Tgid: 300}: {ExeIno: 20, ExeDev: 8<<20 | 1},
	}
	if fmt.Sprint(table.entries) != fmt.Sprint(want) {
		t.Fatalf("entries %v, want %v", table.entries, want)
	}
	if l.Len() != 2 {
		t.Fatalf("%d processes in the lineage, want 2", l.Len())
	}
	child := sensor.ProcessKey{PID: 900, Start: 1000 * sensor.TickNS}
	l.Fork(child, sensor.ProcessKey{PID: 300, Start: 500 * sensor.TickNS})
	ps, known := l.Parents(child)
	if len(ps) != 1 || ps[0].Program.Path != "/usr/bin/bash" || ps[0].Comm != "bash" || known {
		t.Fatalf("parents %+v known %v; want the proven bash, then a parent that is not known", ps, known)
	}
	child = sensor.ProcessKey{PID: 901, Start: 1000 * sensor.TickNS}
	l.Fork(child, sensor.ProcessKey{PID: 1, Start: 2 * sensor.TickNS})
	if ps, known := l.Parents(child); len(ps) != 1 || !known {
		t.Fatalf("parents %+v known %v; want the first process, and the chain whole", ps, known)
	}
}

// An entry the kernel wrote first stays: the kernel's is the newer. A map
// that refuses an entry is counted.
func TestSeedKeepsTheKernelsEntryAndCountsRefusals(t *testing.T) {
	p := fakeProcs{procs: map[uint32]fakeProc{
		300: {sensor.Stat{Comm: "bash", PPID: 1, StartTicks: 500}, exeAt("/usr/bin/bash", bashFile, 500)},
		301: {sensor.Stat{Comm: "curl", PPID: 1, StartTicks: 510}, exeAt("/usr/bin/curl", curlID, 510)},
	}}
	kernels := execEntry{ExeIno: 99, ExeDev: 1, Time: 5, UID: 1000, Flags: execCharged}
	table := &fakeTable{entries: map[execKey]execEntry{{Start: 500, Tgid: 300}: kernels}, full: true}
	missed, err := seed(p, table, sensor.NewLineage(16), true)
	if err != nil || missed != 1 {
		t.Fatalf("seed: %d missed, %v; want 1 (curl), and no error", missed, err)
	}
	if table.entries[execKey{Start: 500, Tgid: 300}] != kernels {
		t.Fatalf("the seed replaced the kernel's entry: %+v", table.entries)
	}
}

// A process whose executable is on overlayfs gets no exec entry, and one on
// btrfs only where the programs record btrfs's subvolume device: elsewhere
// stat may name another device or inode than the kernel records, and its
// connects would read as an executable changed. It shows as "no exec
// record" instead, and is still in the lineage.
func TestSeedWritesNoEntryWhereStatMayDiffer(t *testing.T) {
	onFS := func(path string, f sensor.FileID, ticks uint64, magic int64) *sensor.Exe {
		e := exeAt(path, f, ticks)
		e.FSMagic = magic
		return e
	}
	p := fakeProcs{procs: map[uint32]fakeProc{
		300: {sensor.Stat{Comm: "bash", PPID: 1, StartTicks: 500}, onFS("/usr/bin/bash", bashFile, 500, btrfsMagic)},
		301: {sensor.Stat{Comm: "curl", PPID: 1, StartTicks: 510}, onFS("/usr/bin/curl", curlID, 510, overlayfsMagic)},
		302: {sensor.Stat{Comm: "init", PPID: 0, StartTicks: 2}, onFS("/sbin/init", initFile, 2, 0xef53)}, // ext4
	}}
	for _, tt := range []struct {
		btrfsTypes bool
		want       []execKey
	}{
		{false, []execKey{{Start: 2, Tgid: 302}}},
		{true, []execKey{{Start: 2, Tgid: 302}, {Start: 500, Tgid: 300}}},
	} {
		table := &fakeTable{entries: map[execKey]execEntry{}}
		l := sensor.NewLineage(16)
		if missed, err := seed(p, table, l, tt.btrfsTypes); err != nil || missed != 0 {
			t.Fatalf("seed: %d missed, %v", missed, err)
		}
		keys, _ := table.Keys()
		slices.SortFunc(keys, func(a, b execKey) int { return int(a.Tgid) - int(b.Tgid) })
		slices.SortFunc(tt.want, func(a, b execKey) int { return int(a.Tgid) - int(b.Tgid) })
		if !slices.Equal(keys, tt.want) {
			t.Fatalf("btrfs types %v: entries %v; want %v", tt.btrfsTypes, table.entries, tt.want)
		}
		if l.Len() != 3 {
			t.Fatalf("%d processes in the lineage, want 3", l.Len())
		}
	}
}

// The sweep removes the entries of processes that are gone or whose PID
// another process holds, keeps those it cannot read, and prunes the
// accounts.
func TestSweep(t *testing.T) {
	p := fakeProcs{
		procs: map[uint32]fakeProc{
			1:   {stat: sensor.Stat{StartTicks: 2}},
			300: {stat: sensor.Stat{StartTicks: 777}}, // the PID was used again
		},
		statErr: map[uint32]bool{500: true},
	}
	table := &fakeTable{entries: map[execKey]execEntry{
		{Start: 2, Tgid: 1}:     {},
		{Start: 500, Tgid: 300}: {},
		{Start: 600, Tgid: 400}: {}, // gone
		{Start: 700, Tgid: 500}: {}, // unreadable
	}}
	removed, err := sweep(p, table)
	if err != nil || removed != 2 {
		t.Fatalf("sweep removed %d, %v; want 2", removed, err)
	}
	var left []string
	for k := range table.entries {
		left = append(left, fmt.Sprint(k.Tgid))
	}
	slices.Sort(left)
	if strings.Join(left, " ") != "1 500" || table.recounted != 1 {
		t.Fatalf("left %v, recounted %d times", left, table.recounted)
	}
}

// The doctor line of the exec records: a pass at zero, a fault that names
// each cause and the account past its share.
func TestExecCheck(t *testing.T) {
	tests := []struct {
		name        string
		full, share uint64
		uid         uint32
		err         error
		status      sensor.Status
		msg         string
	}{
		{"none", 0, 0, 0, nil, sensor.OK, "every process zoyya saw start has an exec record"},
		{"a full map", 3, 0, 0, nil, sensor.Fail,
			"3 process(es) started without an exec record: the exec map of 131072 processes, or its table of accounts, was full; their connections show as unknown"},
		{"an account past its share", 0, 5, 1000, nil, sensor.Fail,
			"5 process(es) started without an exec record: their account held its share of 32768 processes (last: account 1000); their connections show as unknown"},
		{"both", 1, 2, 1001, nil, sensor.Fail,
			"1 process(es) started without an exec record: the exec map of 131072 processes, or its table of accounts, was full; " +
				"2 process(es) started without an exec record: their account held its share of 32768 processes (last: account 1001); their connections show as unknown"},
		{"unreadable", 0, 0, 0, errors.New("bad file descriptor"), sensor.Fail,
			"the count of processes without an exec record cannot be read: bad file descriptor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := execCheck(tt.full, tt.share, tt.uid, tt.err)
			if c.Name != "exec records" || c.Status != tt.status || c.Message != tt.msg {
				t.Fatalf("%+v", c)
			}
			if (c.Status == sensor.Fail) != (c.Fix != "") {
				t.Fatalf("%+v: a fault has a fix, a pass has none", c)
			}
			if tt.share > 0 && !strings.Contains(c.Fix, fmt.Sprintf("account %d", tt.uid)) {
				t.Fatalf("the fix %q does not name the account", c.Fix)
			}
		})
	}
}

// Only charged entries count, each for its own account.
func TestChargesCountOnlyChargedEntries(t *testing.T) {
	got := charges([]execEntry{{UID: 1000, Flags: execCharged}, {UID: 1000, Flags: execCharged}, {UID: 1000},
		{UID: 0, Flags: execCharged}, {UID: 7}})
	if len(got) != 2 || got[1000] != 2 || got[0] != 1 {
		t.Fatalf("charges %v, want 1000: 2 and 0: 1", got)
	}
}
