package sensor

import "testing"

// curl, as a look-up at its path finds it: made at 50 s, 2048 bytes.
const (
	curlBirth = 50_000_000_000
	curlSize  = 2048
)

// clock is a time since boot that a test moves.
type clock struct{ ns uint64 }

func (c *clock) now() uint64 { return c.ns }

// proveCurl proves curl at its path at the clock's time, as a running curl
// shows it in /proc, and returns the cache.
func proveCurl(t *testing.T, c *clock) *Proofs {
	t.Helper()
	proofs := NewProofs(ProofFiles, c.now)
	running := Exe{Link: "/usr/bin/curl", File: curlFile, Stamp: Stamp{Size: curlSize}, StartTicks: 1234,
		Birth: curlBirth, HasBirth: true}
	h := fakeHost{exe: map[uint32]Exe{42: running}, files: map[string]FileID{"/usr/bin/curl": curlFile}, proofs: proofs}
	if p := Identify(h, curlKernel); p.Why != WhyProven {
		t.Fatalf("the first curl: %+v", p)
	}
	return proofs
}

// A process that ended before /proc was read is named from the kernel's
// record when that file was proven at a path before the process started
// and that path still holds the same file; in every other case it stays
// unknown, with the cause it had.
func TestAProgramThatEndedIsNamedOnlyFromAProvenFile(t *testing.T) {
	later := curlKernel
	later.Process = ProcessKey{PID: 77, Start: 20_000_000_000}
	early := later
	early.Process.Start = 5_000_000_000 // before the proof at 10 s
	other := later
	other.ExeIno = 999
	pathHolds := map[string]FileID{"/usr/bin/curl": curlFile}
	tests := []struct {
		name  string
		k     Kernel
		files map[string]FileID
		size  int64
		birth int64
		gone  Exe // what /proc shows for PID 77; zero: nothing
		want  Why // the proof
		path  string
	}{
		{"proven before, still at its path", later, pathHolds, curlSize, curlBirth, Exe{}, WhyProven, "/usr/bin/curl"},
		{"started before the proof", early, pathHolds, curlSize, curlBirth, Exe{}, WhyGone, ""},
		{"another inode", other, pathHolds, curlSize, curlBirth, Exe{}, WhyGone, ""},
		{"the path holds another file", later, map[string]FileID{"/usr/bin/curl": {Dev: 0x801, Ino: 4321}}, curlSize, curlBirth, Exe{}, WhyGone, ""},
		{"the inode made again", later, pathHolds, curlSize, curlBirth + 1, Exe{}, WhyGone, ""},
		{"another size", later, pathHolds, curlSize + 1, curlBirth, Exe{}, WhyGone, ""},
		{"no birth time now", later, pathHolds, curlSize, -curlBirth, Exe{}, WhyGone, ""},
		{"the path is gone", later, map[string]FileID{}, curlSize, curlBirth, Exe{}, WhyGone, ""},
		{"the PID is another process's", later, pathHolds, curlSize, curlBirth,
			Exe{Link: "/usr/bin/bash", File: FileID{Dev: 0x801, Ino: 7}, StartTicks: 9999}, WhyProven, "/usr/bin/curl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{ns: 10_000_000_000}
			proofs := proveCurl(t, c)
			c.ns = 30_000_000_000
			h := fakeHost{exe: map[uint32]Exe{}, files: tt.files, proofs: proofs, hash: "ab",
				sizes: map[string]int64{"/usr/bin/curl": tt.size}, births: map[string]int64{"/usr/bin/curl": tt.birth}}
			if tt.gone.Link != "" {
				h.exe[77] = tt.gone
			}
			p := Identify(h, tt.k)
			wantWhy := tt.want
			if wantWhy == WhyGone && tt.gone.Link != "" {
				wantWhy = WhyExeDiffers
			}
			if p.Why != wantWhy || p.Path != tt.path || p.Hash != "" {
				t.Fatalf("Identify = %+v, want %v at %q and no hash", p, wantWhy, tt.path)
			}
		})
	}
}

// Without a clock, or without the kernel's inode, or with a flag that
// fails step 0, nothing that ended is proven.
func TestAProgramThatEndedStaysUnknownWithoutTheFacts(t *testing.T) {
	ended := curlKernel
	ended.Process = ProcessKey{PID: 77, Start: 20_000_000_000}
	files := map[string]FileID{"/usr/bin/curl": curlFile}
	look := fakeHost{files: files, sizes: map[string]int64{"/usr/bin/curl": curlSize},
		births: map[string]int64{"/usr/bin/curl": curlBirth}}

	noClock := NewProofs(ProofFiles, nil)
	running := Exe{Link: "/usr/bin/curl", File: curlFile, Stamp: Stamp{Size: curlSize}, StartTicks: 1234, Birth: curlBirth, HasBirth: true}
	h := look
	h.exe, h.proofs = map[uint32]Exe{42: running}, noClock
	if p := Identify(h, curlKernel); p.Why != WhyProven {
		t.Fatalf("the first curl: %+v", p)
	}
	h.exe = map[uint32]Exe{}
	if p := Identify(h, ended); p.Why != WhyGone || p.Path != "" {
		t.Fatalf("no clock: %+v", p)
	}

	c := &clock{ns: 10_000_000_000}
	h.proofs = proveCurl(t, c)
	c.ns = 30_000_000_000
	for name, k := range map[string]Kernel{
		"no inode":           func() Kernel { k := ended; k.ExeIno = 0; return k }(),
		"no exec record":     func() Kernel { k := ended; k.NoExecRecord = true; return k }(),
		"executable changed": func() Kernel { k := ended; k.ExeChanged = true; return k }(),
	} {
		if p := Identify(h, k); p.Path != "" || p.Why == WhyProven {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// A file the cache evicted proves nothing that ended later.
func TestAnEvictedFileProvesNoProgramThatEnded(t *testing.T) {
	c := &clock{ns: 10_000_000_000}
	proofs := NewProofs(1, c.now)
	files := map[string]FileID{"/usr/bin/curl": curlFile, "/usr/bin/wget": {Dev: 0x801, Ino: 2}}
	h := fakeHost{files: files, proofs: proofs, sizes: map[string]int64{"/usr/bin/curl": curlSize},
		births: map[string]int64{"/usr/bin/curl": curlBirth}}
	h.exe = map[uint32]Exe{42: {Link: "/usr/bin/curl", File: curlFile, Stamp: Stamp{Size: curlSize}, StartTicks: 1234, Birth: curlBirth, HasBirth: true}}
	Identify(h, curlKernel)
	wget := Kernel{Process: ProcessKey{PID: 43, Start: 12_340_000_000}, ExeDev: 8<<20 | 1, ExeIno: 2}
	h.exe = map[uint32]Exe{43: {Link: "/usr/bin/wget", File: FileID{Dev: 0x801, Ino: 2}, StartTicks: 1234, Birth: 1, HasBirth: true}}
	if p := Identify(h, wget); p.Why != WhyProven {
		t.Fatalf("wget: %+v", p)
	}
	c.ns = 30_000_000_000
	h.exe = map[uint32]Exe{}
	ended := curlKernel
	ended.Process = ProcessKey{PID: 77, Start: 20_000_000_000}
	if p := Identify(h, ended); p.Why != WhyGone {
		t.Fatalf("evicted: %+v", p)
	}
	if len(proofs.byFile) != 1 {
		t.Fatalf("byFile holds %d files, want 1", len(proofs.byFile))
	}
}
