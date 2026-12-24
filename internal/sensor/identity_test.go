package sensor

import (
	"errors"
	"io/fs"
	"slices"
	"testing"
)

// fakeHost is a /proc and a host file system as a table.
type fakeHost struct {
	exe    map[uint32]Exe
	files  map[string]FileID
	hash   string  // what Hash answers for every file
	proofs *Proofs // nil keeps none
	// sizes and births are what LookUp gives for each path. A path with no
	// birth has no birth time; a negative birth is a file system that keeps
	// none while the field still holds that value, negated.
	sizes, births map[string]int64
}

func (h fakeHost) Hash(uint32, Exe) string { return h.hash }
func (h fakeHost) Proofs() *Proofs         { return h.proofs }

func (h fakeHost) Exe(pid uint32) (Exe, error) {
	e, ok := h.exe[pid]
	if !ok {
		return Exe{}, fs.ErrNotExist
	}
	return e, nil
}

func (h fakeHost) LookUp(path string) (HostFile, error) {
	f, err := h.InRoot(path)
	b := h.births[path]
	return HostFile{File: f, Size: h.sizes[path], Birth: max(b, -b), HasBirth: b > 0}, err
}

func (h fakeHost) InRoot(path string) (FileID, error) {
	f, ok := h.files[path]
	if !ok {
		return FileID{}, fs.ErrNotExist
	}
	return f, nil
}

// curl as the kernel records it: device 8:1 (kernel encoding 8<<20 | 1),
// inode 1234, started 12.34 s after boot.
var curlKernel = Kernel{Process: ProcessKey{PID: 42, Start: 12_340_000_000}, ExeDev: 8<<20 | 1, ExeIno: 1234}

// The same file as stat shows it: st_dev 0x801 for 8:1.
var curlFile = FileID{Dev: 0x801, Ino: 1234}

func TestIdentify(t *testing.T) {
	proc := Exe{Link: "/usr/bin/curl", File: curlFile, StartTicks: 1234}
	tests := []struct {
		name  string
		exe   map[uint32]Exe
		files map[string]FileID
		path  string
		shown string
		why   Why
	}{
		{"the path names the file the kernel ran", map[uint32]Exe{42: proc},
			map[string]FileID{"/usr/bin/curl": curlFile}, "/usr/bin/curl", "/usr/bin/curl", WhyProven},
		{"the process is gone", nil, map[string]FileID{"/usr/bin/curl": curlFile}, "", "", WhyGone},
		{"the PID was reused: another start time", map[uint32]Exe{42: {Link: "/usr/bin/curl", File: curlFile, StartTicks: 1300}},
			map[string]FileID{"/usr/bin/curl": curlFile}, "", "/usr/bin/curl", WhyExeDiffers},
		{"the process ran exec since: another file", map[uint32]Exe{42: {Link: "/usr/bin/wget", File: FileID{Dev: 0x801, Ino: 99}, StartTicks: 1234}},
			map[string]FileID{"/usr/bin/wget": {Dev: 0x801, Ino: 99}}, "", "/usr/bin/wget", WhyExeDiffers},
		{"the same inode on another device", map[uint32]Exe{42: {Link: "/usr/bin/curl", File: FileID{Dev: 0x802, Ino: 1234}, StartTicks: 1234}},
			map[string]FileID{"/usr/bin/curl": {Dev: 0x802, Ino: 1234}}, "", "/usr/bin/curl", WhyExeDiffers},
		{"its own mount namespace shows a host path of another file", map[uint32]Exe{42: proc},
			map[string]FileID{"/usr/bin/curl": {Dev: 0x801, Ino: 777}}, "", "/usr/bin/curl", WhyNotOnHost},
		{"the path is not on the host at all", map[uint32]Exe{42: proc}, nil, "", "/usr/bin/curl", WhyNotOnHost},
		{"the file was deleted", map[uint32]Exe{42: {Link: "/usr/bin/curl (deleted)", File: curlFile, StartTicks: 1234}},
			map[string]FileID{"/usr/bin/curl": {Dev: 0x801, Ino: 5555}}, "", "/usr/bin/curl (deleted)", WhyNotOnHost},
		{"a link text that is not an absolute path", map[uint32]Exe{42: {Link: "curl", File: curlFile, StartTicks: 1234}},
			map[string]FileID{"curl": curlFile}, "", "curl", WhyNotOnHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Identify(fakeHost{exe: tt.exe, files: tt.files}, curlKernel)
			if got.Path != tt.path || got.Shown != tt.shown || got.Why != tt.why {
				t.Fatalf("Identify = %+v, want path %q shown %q why %v", got, tt.path, tt.shown, tt.why)
			}
		})
	}
}

// A kernel record with no executable (a task without memory: the reads
// gave zeros) is never proven, even when /proc agrees on zeros.
func TestIdentifyNeverProvesAnEmptyRecord(t *testing.T) {
	k := Kernel{Process: ProcessKey{PID: 7}}
	h := fakeHost{exe: map[uint32]Exe{7: {Link: "/x"}}, files: map[string]FileID{"/x": {}}}
	if got := Identify(h, k); got.Path != "" || got.Why == WhyProven {
		t.Fatalf("Identify = %+v", got)
	}
}

func TestUserDev(t *testing.T) {
	tests := []struct {
		name   string
		kernel uint32
		want   uint64
	}{
		{"8:1, the first partition of the first SCSI disk", 8<<20 | 1, 0x801},
		{"0:0", 0, 0},
		{"259:3, an NVMe partition", 259<<20 | 3, 0x10303},
		{"a minor above 255 (0:300), as glibc's makedev gives it", 300, 0x10002c},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := userDev(tt.kernel); got != tt.want {
				t.Fatalf("userDev(%#x) = %#x, want %#x", tt.kernel, got, tt.want)
			}
		})
	}
}

func TestStartTicks(t *testing.T) {
	// The kernel prints start_boottime in /proc/<pid>/stat as clock ticks of
	// 100 per second.
	if got := startTicks(12_349_999_999); got != 1234 {
		t.Fatalf("startTicks = %d, want 1234", got)
	}
}

func TestParseStat(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want Stat
		err  bool
	}{
		{"a plain line", "42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000 10 18446744073709551615",
			Stat{Comm: "curl", PPID: 1, StartTicks: 1234}, false},
		{"a name with spaces and parentheses", "42 (a) b) (c) S 7 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000",
			Stat{Comm: "a) b) (c", PPID: 7, StartTicks: 1234}, false},
		{"the first process", "1 (systemd) S 0 1 1 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 2 1000",
			Stat{Comm: "systemd", PPID: 0, StartTicks: 2}, false},
		{"too few fields", "42 (curl) S 1 42", Stat{}, true},
		{"no name", "42 curl S 1", Stat{}, true},
		{"a closing parenthesis before the opening one", "42 )curl( S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234", Stat{}, true},
		{"a start that is not a number", "42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 x 1000", Stat{}, true},
		{"a parent that is not a number", "42 (curl) S p 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000", Stat{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseStat([]byte(tt.stat))
			if (err != nil) != tt.err || got != tt.want {
				t.Fatalf("ParseStat = %+v, %v; want %+v, error %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func FuzzParseStat(f *testing.F) {
	f.Add([]byte("42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000"))
	f.Add([]byte("1 ())) R"))
	f.Add([]byte(")("))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseStat(b)
	})
}

// KernelDev is the inverse of userDev for every device the kernel's own
// encoding holds: the daemon writes exec entries for the processes it reads
// from /proc in the encoding the programs record.
func TestKernelDev(t *testing.T) {
	tests := []struct {
		name string
		user uint64
		want uint32
	}{
		{"8:1", 0x801, 8<<20 | 1},
		{"259:3", 0x10303, 259<<20 | 3},
		{"0:300", 0x10002c, 300},
		{"4095:1048575, the largest", 0xffff_ffff, 4095<<20 | 1048575},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := KernelDev(tt.user)
			if got != tt.want {
				t.Fatalf("KernelDev(%#x) = %#x, want %#x", tt.user, got, tt.want)
			}
			if back := userDev(got); back != tt.user {
				t.Fatalf("userDev(KernelDev(%#x)) = %#x", tt.user, back)
			}
		})
	}
}

// What the kernel says at the hook decides before /proc is read: a process
// without an exec record, or whose executable is not the file of its exec,
// is unknown even when /proc and the host agree on a path.
func TestIdentifyTrustsTheExecRecordFirst(t *testing.T) {
	h := fakeHost{exe: map[uint32]Exe{42: {Link: "/usr/bin/curl", File: curlFile, StartTicks: 1234}},
		files: map[string]FileID{"/usr/bin/curl": curlFile}}
	tests := []struct {
		name string
		k    func(*Kernel)
		why  Why
	}{
		{"no exec record", func(k *Kernel) { k.NoExecRecord = true }, WhyNoExecRecord},
		{"the executable changed since the exec", func(k *Kernel) { k.ExeChanged = true }, WhyExeChanged},
		{"both", func(k *Kernel) { k.NoExecRecord, k.ExeChanged = true, true }, WhyNoExecRecord},
		{"neither", func(*Kernel) {}, WhyProven},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := curlKernel
			tt.k(&k)
			got := Identify(h, k)
			if got.Why != tt.why || (got.Path != "") != (tt.why == WhyProven) {
				t.Fatalf("Identify = %+v, want why %v", got, tt.why)
			}
		})
	}
}

func TestDisplay(t *testing.T) {
	tests := []struct {
		name string
		p    Program
		comm string
		want string
	}{
		{"proven", Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: WhyProven}, "curl", "/usr/bin/curl"},
		{"not on the host", Program{Shown: "/usr/bin/curl", Why: WhyNotOnHost}, "curl", "not on the host: /usr/bin/curl"},
		{"gone", Program{Why: WhyGone}, "curl", "unknown (curl)"},
		{"not on the host, nothing shown", Program{Why: WhyNotOnHost}, "curl", "unknown (curl)"},
		{"another file", Program{Shown: "/usr/bin/wget", Why: WhyExeDiffers}, "wget", "unknown, file or process changed (wget)"},
		{"the executable changed", Program{Why: WhyExeChanged}, "curl", "unknown, executable changed (curl)"},
		{"no exec record", Program{Why: WhyNoExecRecord}, "curl", "unknown, no exec record (curl)"},
		{"exec since the connect", Program{Why: WhyExecSince}, "bash", "unknown, ran exec since it connected (bash)"},
		{"exec record lost", Program{Why: WhyRecordLost}, "sh", "unknown, exec record lost (sh)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.Display(tt.comm); got != tt.want {
				t.Fatalf("Display = %q, want %q", got, tt.want)
			}
		})
	}
}

// ParseDisplay reads back every text Display writes, with the name of the
// process however odd it is: brackets, the words of another cause, a path.
func TestParseDisplayReadsEveryTextDisplayWrites(t *testing.T) {
	comms := []string{"curl", "a (b)", "x)", "unknown (y)", ", no exec record (z", "/usr/bin/fake", ""}
	for why := WhyGone; why <= WhyProven; why++ {
		for _, comm := range comms {
			p := Program{Why: why, Shown: "/opt/app"}
			if why == WhyProven {
				p.Path = "/usr/bin/curl"
			}
			text := p.Display(comm)
			got := ParseDisplay(text)
			switch why {
			case WhyProven:
				if got != (Proof{Proof: ProofProven, Name: "/usr/bin/curl"}) {
					t.Errorf("%q: %+v", text, got)
				}
			case WhyNotOnHost:
				if got != (Proof{Proof: ProofNotOnHost, Name: "/opt/app"}) {
					t.Errorf("%q: %+v", text, got)
				}
			default:
				if got.Proof != ProofUnknown || got.Name != comm {
					t.Errorf("why %d, %q: %+v", why, text, got)
				}
				if want := reasonOf(why); got.Reason != want {
					t.Errorf("why %d, %q: reason %q, want %q", why, text, got.Reason, want)
				}
			}
		}
	}
}

// reasonOf is the reason word of each step, written out by hand.
func reasonOf(w Why) string {
	return map[Why]string{
		WhyGone: ReasonNotKnown, WhyNoExecRecord: "no_exec_record", WhyExeChanged: "executable_changed",
		WhyExecSince: "exec_since_connect", WhyRecordLost: "exec_record_lost", WhyExeDiffers: "process_changed",
	}[w]
}

// A text Display never writes is never proven: only a leading "/" is.
func TestParseDisplayNeverProvesAStrangeText(t *testing.T) {
	for _, text := range []string{"", "usr/bin/curl", " /usr/bin/curl", "unknown", "unknown, gone", "unknown, no exec record",
		"Unknown (curl)", "not on the host:/x", "\\x2fusr"} {
		got := ParseDisplay(text)
		if got.Proof == ProofProven {
			t.Errorf("%q is read as proven", text)
		}
		if got.Proof == ProofUnknown && !slices.Contains(Reasons(), got.Reason) {
			t.Errorf("%q: reason %q is not a reason word", text, got.Reason)
		}
	}
}

func TestIdentifyPassesOnlyHostErrorsItKnows(t *testing.T) {
	// Any error from the host is "not proven", never a path.
	h := errHost{}
	if got := Identify(h, curlKernel); got.Path != "" || got.Why != WhyGone {
		t.Fatalf("Identify = %+v", got)
	}
}

type errHost struct{}

func (errHost) Exe(uint32) (Exe, error)         { return Exe{}, errors.New("permission denied") }
func (errHost) InRoot(string) (FileID, error)   { return curlFile, nil }
func (errHost) Hash(uint32, Exe) string         { return "ba7816bf" }
func (errHost) Proofs() *Proofs                 { return NewProofs(1, nil) }
func (errHost) LookUp(string) (HostFile, error) { return HostFile{File: curlFile}, nil }

// A proven program carries the hash the host has for its file; a program
// that is not proven carries none, whatever the host has.
func TestIdentifyGivesOnlyAProvenProgramItsHash(t *testing.T) {
	const sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	proc := Exe{Link: "/usr/bin/curl", File: curlFile, StartTicks: 1234}
	h := fakeHost{exe: map[uint32]Exe{42: proc}, files: map[string]FileID{"/usr/bin/curl": curlFile}, hash: sum}
	if got := Identify(h, curlKernel); got.Why != WhyProven || got.Hash != sum {
		t.Fatalf("proven: %+v, want the hash %s", got, sum)
	}
	h.files = map[string]FileID{"/usr/bin/curl": {Dev: 0x801, Ino: 777}}
	if got := Identify(h, curlKernel); got.Why != WhyNotOnHost || got.Hash != "" {
		t.Fatalf("not on the host: %+v, want no hash", got)
	}
	k := curlKernel
	k.ExeChanged = true
	if got := Identify(h, k); got.Hash != "" {
		t.Fatalf("executable changed: %+v, want no hash", got)
	}
}
