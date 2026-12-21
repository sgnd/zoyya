package sensor

import (
	"errors"
	"io/fs"
	"testing"
)

// fakeHost is a /proc and a host file system as a table.
type fakeHost struct {
	exe   map[uint32]Exe
	files map[string]FileID
}

func (h fakeHost) Exe(pid uint32) (Exe, error) {
	e, ok := h.exe[pid]
	if !ok {
		return Exe{}, fs.ErrNotExist
	}
	return e, nil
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

func TestParseStartTicks(t *testing.T) {
	tests := []struct {
		name string
		stat string
		want uint64
		err  bool
	}{
		{"a plain line", "42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000 10 18446744073709551615", 1234, false},
		{"a name with spaces and parentheses", "42 (a) b) (c) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000", 1234, false},
		{"too few fields", "42 (curl) S 1 42", 0, true},
		{"no name", "42 curl S 1", 0, true},
		{"not a number", "42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 x 1000", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseStartTicks([]byte(tt.stat))
			if (err != nil) != tt.err || got != tt.want {
				t.Fatalf("ParseStartTicks = %d, %v; want %d, error %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func FuzzParseStartTicks(f *testing.F) {
	f.Add([]byte("42 (curl) S 1 42 42 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 1000"))
	f.Add([]byte("1 ())) R"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseStartTicks(b)
	})
}

func TestDisplay(t *testing.T) {
	tests := []struct {
		name string
		p    Program
		comm string
		want string
	}{
		{"proven", Program{Path: "/usr/bin/curl", Shown: "/usr/bin/curl", Why: WhyProven}, "curl", "/usr/bin/curl"},
		{"not on the host", Program{Shown: "/usr/bin/curl", Why: WhyNotOnHost}, "curl", "/usr/bin/curl (not on the host)"},
		{"gone", Program{Why: WhyGone}, "curl", "unknown (curl)"},
		{"another file", Program{Shown: "/usr/bin/wget", Why: WhyExeDiffers}, "wget", "unknown (wget)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.Display(tt.comm); got != tt.want {
				t.Fatalf("Display = %q, want %q", got, tt.want)
			}
		})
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

func (errHost) Exe(uint32) (Exe, error)       { return Exe{}, errors.New("permission denied") }
func (errHost) InRoot(string) (FileID, error) { return curlFile, nil }
