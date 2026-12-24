package linux

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/sgnd/zoyya/internal/sensor"
)

// pinnedLayoutSum is the sum pinnedLayout gives for the maps of layout
// layoutVersion. A change to a pinned map in bpf/sensor.c changes it: raise
// layoutVersion and write the new sum here, so a running zoyyad's maps are
// never taken by programs that read them another way.
const pinnedLayoutSum = "a92c2f547eec3c89860033076a8d864530d45fd3f2cde443ee2d72faeda3d110"

func TestThePinnedLayoutHasItsVersion(t *testing.T) {
	spec, err := collectionSpec()
	if errors.Is(err, fs.ErrNotExist) {
		requireObjects(t)
	}
	if err != nil {
		t.Fatal(err)
	}
	got, err := pinnedLayout(spec)
	if err != nil {
		t.Fatal(err)
	}
	if got != pinnedLayoutSum || layoutVersion != 1 {
		t.Fatalf("the pinned maps of layout %d sum to %s, the test says %s: a pinned map changed, so raise layoutVersion "+
			"and write the new sum and version in this test", layoutVersion, got, pinnedLayoutSum)
	}
}

// Every map of pinnedMaps is pinned by name; the rings and the counts are
// not.
func TestOnlyTheStateMapsArePinned(t *testing.T) {
	spec, err := collectionSpec()
	if errors.Is(err, fs.ErrNotExist) {
		requireObjects(t)
	}
	if err != nil {
		t.Fatal(err)
	}
	pinMaps(spec)
	for name, m := range spec.Maps {
		want := ebpf.PinNone
		if slices.Contains(pinnedMaps, name) {
			want = ebpf.PinByName
		}
		if m.Pinning != want {
			t.Errorf("map %s: pinning %v, want %v", name, m.Pinning, want)
		}
	}
	for _, name := range pinnedMaps {
		if spec.Maps[name] == nil {
			t.Errorf("the object has no map %s to pin", name)
		}
	}
}

func TestAGenerationHasOneName(t *testing.T) {
	for name, want := range map[string]bool{"1": true, "42": true, "0": false, "01": false, "+1": false, "-1": false,
		"": false, "x": false, "1x": false, "18446744073709551616": false} {
		if _, ok := generation(name); ok != want {
			t.Errorf("generation(%q) = %v, want %v", name, ok, want)
		}
	}
}

// pinTree makes the folders and files of names under root, a folder for a
// name ending in a slash.
func pinTree(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, n := range names {
		p := filepath.Join(root, n)
		if n[len(n)-1] == '/' {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func exists(t *testing.T, p string) bool {
	t.Helper()
	_, err := os.Lstat(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// The first start makes generation 1; each later start the one after the
// newest, also when a crash left a gap or two generations.
func TestEachStartMakesTheNextGeneration(t *testing.T) {
	root := t.TempDir()
	p := newPinFolders(root, 3)
	g, err := p.newGeneration()
	if err != nil || g != filepath.Join(root, "layout-3", "links", "1") {
		t.Fatalf("first start: %s, %v", g, err)
	}
	pinTree(t, p.links(), "4/", "07/", "x/", "9")
	g, err = p.newGeneration()
	if err != nil || g != filepath.Join(p.links(), "5") {
		t.Fatalf("after generations 1 and 4: %s, %v", g, err)
	}
	fi, err := os.Stat(g)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v, %v", fi.Mode(), err)
	}
}

// A start that crashed after it attached its links, and before it removed
// the older ones, leaves two generations. The next start keeps only its
// own: never none, and never more than one once it retired the rest.
func TestRetireKeepsOnlyTheNewGeneration(t *testing.T) {
	root := t.TempDir()
	p := newPinFolders(root, 2)
	pinTree(t, root,
		"layout-2/exec_map", "layout-2/links/1/zoyya_connect4", "layout-2/links/2/zoyya_connect4",
		"layout-1/exec_map", "layout-1/links/7/zoyya_connect4", // an older layout
		"layout-3/exec_map",            // a newer layout is still not this build's
		"other", "layout-x/", "links/") // names that are not zoyya's layouts
	g, err := p.newGeneration()
	if err != nil {
		t.Fatal(err)
	}
	pinTree(t, g, "zoyya_connect4")
	removed, err := p.retire(g)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(p.links(), "1"), filepath.Join(p.links(), "2"),
		filepath.Join(root, "layout-1"), filepath.Join(root, "layout-3")}
	if !slices.Equal(removed, want) {
		t.Fatalf("removed %q, want %q", removed, want)
	}
	for _, keep := range []string{"layout-2/exec_map", "layout-2/links/3/zoyya_connect4", "other", "layout-x", "links"} {
		if !exists(t, filepath.Join(root, keep)) {
			t.Errorf("%s was removed", keep)
		}
	}
}

// A generation newer than the one retiring belongs to a later start, which
// runs now: it stays.
func TestRetireLeavesANewerGeneration(t *testing.T) {
	root := t.TempDir()
	p := newPinFolders(root, 1)
	pinTree(t, p.links(), "1/", "2/", "3/")
	removed, err := p.retire(filepath.Join(p.links(), "2"))
	if err != nil || !slices.Equal(removed, []string{filepath.Join(p.links(), "1")}) {
		t.Fatalf("%q, %v", removed, err)
	}
	if !exists(t, filepath.Join(p.links(), "3")) {
		t.Fatal("the newer generation was removed")
	}
}

func TestRetireRefusesAPathThatIsNotAGeneration(t *testing.T) {
	root := t.TempDir()
	p := newPinFolders(root, 1)
	pinTree(t, p.links(), "1/", "2/")
	for _, g := range []string{root, filepath.Join(root, "2"), filepath.Join(p.links(), "02"), filepath.Join(t.TempDir(), "links", "2")} {
		if _, err := p.retire(g); err == nil {
			t.Errorf("retire(%s) took it", g)
		}
	}
	if !exists(t, filepath.Join(p.links(), "1")) {
		t.Fatal("a refused retire removed a generation")
	}
}

// Older programs that could not be detached are a fault doctor names, with
// a fix; none, or all detached, is fine.
func TestTheLineOfOlderPrograms(t *testing.T) {
	if c := retireCheck(nil, errors.New("busy")); c.Status != sensor.Fail || c.Fix == "" {
		t.Errorf("a failed removal: %+v", c)
	}
	for _, removed := range [][]string{nil, {"a", "b"}} {
		if c := retireCheck(removed, nil); c.Status != sensor.OK {
			t.Errorf("removed %q: %+v", removed, c)
		}
	}
	if c := programsCheck("/cg", nil); !strings.Contains(c.Message, "not pinned") {
		t.Errorf("unpinned: %q", c.Message)
	}
	p := newPinFolders("/sys/fs/bpf/zoyya", 1)
	if c := programsCheck("/cg", &p); !strings.Contains(c.Message, "/sys/fs/bpf/zoyya/layout-1") {
		t.Errorf("pinned: %q", c.Message)
	}
}
