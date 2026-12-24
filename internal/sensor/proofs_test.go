package sensor

import (
	"fmt"
	"sync"
	"testing"
)

// firefox, as the kernel records it and as /proc shows it while the file
// is still at its path: device 8:1, inode 5000, made at 100 s.
var (
	firefoxKernel = Kernel{Process: ProcessKey{PID: 42, Start: 12_340_000_000}, ExeDev: 8<<20 | 1, ExeIno: 5000}
	firefoxFile   = FileID{Dev: 0x801, Ino: 5000}
	firefoxExe    = Exe{Link: "/usr/bin/firefox", File: firefoxFile, Stamp: Stamp{Size: 4096}, StartTicks: 1234,
		Birth: 100_000_000_000, HasBirth: true}
)

// upgraded is e after a package upgrade put a new file at its path: the
// running program's link names the old file as deleted.
func upgraded(e Exe) Exe {
	e.Link += " (deleted)"
	return e
}

// A program proven at a path keeps that path after its file is replaced
// while it runs, and only that path; a reused inode number with another
// birth time, another size, a file system without birth time, another
// path, and a file not proven before stay unknown. The host's path names
// the new file in every case.
func TestAReplacedExecutableKeepsItsProvenPath(t *testing.T) {
	newFile := map[string]FileID{"/usr/bin/firefox": {Dev: 0x801, Ino: 5001}}
	reused := upgraded(firefoxExe)
	reused.Birth = 200_000_000_000
	noBirth := upgraded(firefoxExe)
	noBirth.HasBirth, noBirth.Birth = false, 0
	other := upgraded(firefoxExe)
	other.Link = "/usr/bin/other (deleted)"
	resized := upgraded(firefoxExe)
	resized.Stamp.Size = 8192
	tests := []struct {
		name                 string
		proven               bool // firefoxExe was proven at its path first
		exe                  Exe
		path                 string
		notProven, noBirthed uint64
	}{
		{"proven before, then replaced", true, upgraded(firefoxExe), "/usr/bin/firefox", 0, 0},
		{"the inode number reused, another birth time", true, reused, "", 1, 0},
		{"another size", true, resized, "", 1, 0},
		{"no birth time", true, noBirth, "", 0, 1},
		{"another path", true, other, "", 1, 0},
		{"not proven before", false, upgraded(firefoxExe), "", 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proofs := NewProofs(ProofFiles, nil)
			if tt.proven {
				h := fakeHost{exe: map[uint32]Exe{42: firefoxExe}, files: map[string]FileID{"/usr/bin/firefox": firefoxFile}, proofs: proofs}
				if p := Identify(h, firefoxKernel); p.Why != WhyProven {
					t.Fatalf("before the upgrade: %+v", p)
				}
			}
			h := fakeHost{exe: map[uint32]Exe{42: tt.exe}, files: newFile, proofs: proofs, hash: "ab"}
			p := Identify(h, firefoxKernel)
			if tt.path != "" && (p.Why != WhyProven || p.Path != tt.path || p.Shown != tt.exe.Link || p.Hash != "ab") {
				t.Fatalf("Identify = %+v, want proven at %s", p, tt.path)
			}
			if tt.path == "" && (p.Why != WhyNotOnHost || p.Path != "" || p.Hash != "") {
				t.Fatalf("Identify = %+v, want not on the host", p)
			}
			if n, b := proofs.Counts(); n != tt.notProven || b != tt.noBirthed {
				t.Fatalf("counts %d, %d; want %d, %d", n, b, tt.notProven, tt.noBirthed)
			}
		})
	}
}

// A link that names no deleted file takes no exception, even when the
// cache knows the file at that path: the host lookup decides alone, and
// nothing is counted.
func TestOnlyADeletedLinkTakesTheException(t *testing.T) {
	proofs := NewProofs(ProofFiles, nil)
	proofs.add(firefoxExe, "/usr/bin/firefox")
	h := fakeHost{exe: map[uint32]Exe{42: firefoxExe}, files: map[string]FileID{"/usr/bin/firefox": {Dev: 0x801, Ino: 5001}}, proofs: proofs}
	if p := Identify(h, firefoxKernel); p.Why != WhyNotOnHost || p.Path != "" {
		t.Fatalf("Identify = %+v", p)
	}
	if n, b := proofs.Counts(); n != 0 || b != 0 {
		t.Fatalf("counts %d, %d", n, b)
	}
}

// Without a cache (a nil *Proofs) a replaced program is unknown.
func TestNoProofsKeepNothing(t *testing.T) {
	var proofs *Proofs
	proofs.add(firefoxExe, "/usr/bin/firefox")
	if got := proofs.replaced(upgraded(firefoxExe)); got != "" {
		t.Fatalf("replaced = %q", got)
	}
	if n, b := proofs.Counts(); n != 0 || b != 0 {
		t.Fatalf("counts %d, %d", n, b)
	}
}

// A file keeps its last four paths, and the cache its most recently used
// files up to its bound.
func TestTheProofsAreBounded(t *testing.T) {
	proofs := NewProofs(2, nil)
	for i := range 5 {
		proofs.add(firefoxExe, fmt.Sprintf("/p%d", i))
	}
	for i, want := range []bool{false, true, true, true, true} {
		e := firefoxExe
		e.Link = fmt.Sprintf("/p%d (deleted)", i)
		if got := proofs.replaced(e) != ""; got != want {
			t.Errorf("path /p%d kept %v, want %v", i, got, want)
		}
	}
	// Two more files push out firefox, used least recently.
	for ino := uint64(1); ino <= 2; ino++ {
		e := firefoxExe
		e.File.Ino = ino
		proofs.add(e, "/other")
	}
	gone := firefoxExe
	gone.Link = "/p4 (deleted)"
	if got := proofs.replaced(gone); got != "" {
		t.Fatalf("firefox still kept at %q", got)
	}
	e := firefoxExe
	e.File.Ino, e.Link = 2, "/other (deleted)"
	if got := proofs.replaced(e); got != "/other" {
		t.Fatalf("the newest file is not kept: %q", got)
	}
}

// The cache serves the reader and the socket lookups at once (run with
// -race).
func TestTheProofsServeSeveralGoroutines(t *testing.T) {
	proofs := NewProofs(16, nil)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 100 {
				e := firefoxExe
				e.File.Ino = uint64(g*100 + i%20)
				proofs.add(e, "/usr/bin/firefox")
				proofs.replaced(upgraded(e))
			}
		})
	}
	wg.Wait()
	if n, _ := proofs.Counts(); n == 800 {
		t.Fatal("no replaced file was found in the cache")
	}
}
