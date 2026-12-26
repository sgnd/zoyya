package linux

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/sgnd/zoyya/internal/sensor"
)

// The pins of zoyyad, in its pin folder (root's, mode 0700):
//
//	layout-<N>/              the layout this build pins
//	layout-<N>/<map>         each map of pinnedMaps
//	layout-<N>/links/<G>/    one generation of links: one start of zoyyad
//	layout-<N>/links/<G>/<program>
//
// A pinned link keeps its program attached after zoyyad ends, and a pinned
// map keeps its entries. A start attaches a new generation of links before
// it removes the older ones, so the hooks never go without a program; with
// multi-attach both run meanwhile, and both read the same fail map, so a
// strict mode stays closed throughout.
// The layout's number is raised whenever a pinned map changes its shape or
// the meaning of its entries: a build with another number then loads maps
// of its own beside the old ones, and removes the old layout only after its
// own links are attached.

// layoutVersion is the number of the layout of the pinned maps. Raise it,
// and the sum in TestThePinnedLayoutHasItsVersion, whenever a map of
// pinnedMaps changes in bpf/sensor.c.
const layoutVersion = 4

// layoutPrefix starts the name of each layout folder. A name in the bpf
// file system has no dot.
const layoutPrefix = "layout-"

// linksFolder holds the generations of links of one layout.
const linksFolder = "links"

// pinnedMaps are the maps whose entries outlive zoyyad: each process's
// exec, each socket's last connect, the kernel's socket marks, the
// accounts charged for exec entries, the fail state, whose heartbeat
// ages once zoyyad is gone, the resolvers of its fail allow list, and the
// standing deny map, which holds while
// zoyyad is gone. They describe processes and sockets
// that run on while zoyyad restarts, and the programs keep them up to date
// meanwhile. The rings and the counts are not pinned: a ring nobody reads
// only fills, and the counts start again with each start of zoyyad.
var pinnedMaps = []string{execMapName, execAccountsName, sockMapName, kernelMarksName, unmarkedName, unmarkedFullName, failMapName, failDNSMapName, standing4Name, standing6Name}

// pinFolders are the folders of one layout in the pin folder root.
type pinFolders struct {
	root   string // the pin folder
	layout string // the folder of this build's layout, in root
}

func newPinFolders(root string, version int) pinFolders {
	return pinFolders{root: root, layout: layoutPrefix + strconv.Itoa(version)}
}

// maps is the folder the maps of the layout are pinned in.
func (p pinFolders) maps() string { return filepath.Join(p.root, p.layout) }

// links is the folder of the generations of links of the layout.
func (p pinFolders) links() string { return filepath.Join(p.root, p.layout, linksFolder) }

// newGeneration makes the folder of the next generation of links, mode
// 0700, and returns its path. The pin folder is root's and closed to every
// other account, so a plain mkdir inside it cannot be raced.
func (p pinFolders) newGeneration() (string, error) {
	for _, dir := range []string{p.maps(), p.links()} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("making %s: %w", dir, err)
		}
	}
	gens, err := generations(p.links())
	if err != nil {
		return "", err
	}
	next := uint64(1)
	if len(gens) > 0 {
		next = gens[len(gens)-1] + 1
	}
	dir := filepath.Join(p.links(), strconv.FormatUint(next, 10))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("making %s: %w", dir, err)
	}
	return dir, nil
}

// generations lists the generations in dir, oldest first. A name that is
// not a generation is left alone.
func generations(dir string) ([]uint64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w", dir, err)
	}
	var gens []uint64
	for _, e := range entries {
		if n, ok := generation(e.Name()); ok && e.IsDir() {
			gens = append(gens, n)
		}
	}
	slices.Sort(gens)
	return gens, nil
}

// generation reads the name of a generation: a decimal number from 1, with
// no sign and no leading zero, so each number has one name.
func generation(name string) (uint64, bool) {
	n, err := strconv.ParseUint(name, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != name {
		return 0, false
	}
	return n, true
}

// retire removes every generation of links of this layout older than gen,
// and every other layout, with its maps and links. Removing a link's pin
// detaches its program once nothing else holds the link, and removing a
// map's pin frees the map once no program uses it. A newer generation than
// gen belongs to a later start, and is left. It returns what it removed.
// What it could not remove stays attached beside gen; the next start tries
// again.
func (p pinFolders) retire(gen string) (removed []string, err error) {
	cur, ok := generation(filepath.Base(gen))
	if !ok || filepath.Dir(gen) != p.links() {
		return nil, fmt.Errorf("%s is not a generation of %s", gen, p.links())
	}
	gens, err := generations(p.links())
	if err != nil {
		return nil, err
	}
	for _, g := range gens {
		if g >= cur {
			continue
		}
		dir := filepath.Join(p.links(), strconv.FormatUint(g, 10))
		if rerr := detachPinned(dir); rerr != nil {
			err = errors.Join(err, rerr)
		}
		if rerr := os.RemoveAll(dir); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		removed = append(removed, dir)
	}
	entries, rerr := os.ReadDir(p.root)
	if rerr != nil {
		return removed, errors.Join(err, fmt.Errorf("listing %s: %w", p.root, rerr))
	}
	for _, e := range entries {
		if e.Name() == p.layout || !isLayout(e.Name()) {
			continue
		}
		dir := filepath.Join(p.root, e.Name())
		// The links first: a map in use by a program that still runs is
		// only freed once that program is detached.
		gensDir := filepath.Join(dir, linksFolder)
		if old, rerr := generations(gensDir); rerr == nil {
			for _, g := range old {
				if rerr := detachPinned(filepath.Join(gensDir, strconv.FormatUint(g, 10))); rerr != nil {
					err = errors.Join(err, rerr)
				}
			}
		}
		if rerr := os.RemoveAll(gensDir); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		if rerr := os.RemoveAll(dir); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		removed = append(removed, dir)
	}
	return removed, err
}

// detachPinned detaches every link pinned in the folder dir of one
// generation, before its pins are removed. Removing a pin alone detaches
// the program only later: the bpf file system drops its hold on the link
// after an RCU grace period, so for a while the old programs would still
// run beside the new ones. A link the kernel cannot detach (a tracepoint's)
// goes with its pin. A file that is not a pinned link is left to the
// removal.
func detachPinned(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("listing %s: %w", dir, err)
	}
	var errs error
	for _, e := range entries {
		l, lerr := link.LoadPinnedLink(filepath.Join(dir, e.Name()), nil)
		if lerr != nil {
			continue
		}
		if derr := l.Detach(); derr != nil && !errors.Is(derr, ebpf.ErrNotSupported) {
			errs = errors.Join(errs, fmt.Errorf("detaching %s: %w", filepath.Join(dir, e.Name()), derr))
		}
		_ = l.Close()
	}
	return errs
}

// isLayout tells whether name is the folder of a layout.
func isLayout(name string) bool {
	n, ok := strings.CutPrefix(name, layoutPrefix)
	if !ok {
		return false
	}
	_, ok = generation(n)
	return ok
}

// pinMaps marks the maps of pinnedMaps in spec to be pinned by name. A map
// the object lacks is left out.
func pinMaps(spec *ebpf.CollectionSpec) {
	for _, name := range pinnedMaps {
		if m := spec.Maps[name]; m != nil {
			m.Pinning = ebpf.PinByName
		}
	}
}

// pinnedLayout is the sum of what the pinned maps of spec are: for each,
// its type, sizes, entries, flags and the declarations of its key and
// value. The kernel checks only the sizes when zoyyad loads a pinned map;
// this sum also sees a field that moved or changed its type.
func pinnedLayout(spec *ebpf.CollectionSpec) (string, error) {
	var b strings.Builder
	var f btf.GoFormatter
	for _, name := range pinnedMaps {
		m := spec.Maps[name]
		if m == nil {
			return "", fmt.Errorf("the eBPF object has no map %s", name)
		}
		fmt.Fprintf(&b, "%s %v %d %d %d %#x\n", name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries, m.Flags)
		for i, typ := range []btf.Type{m.Key, m.Value} {
			if typ == nil {
				continue
			}
			part := [...]string{"key", "value"}[i]
			decl, err := f.TypeDeclaration(name+"_"+part, typ)
			if err != nil {
				return "", fmt.Errorf("the %s of %s: %w", part, name, err)
			}
			b.WriteString(decl + "\n")
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

// programsCheck is the doctor line of programs that run: what they see,
// and whether they stay attached while zoyyad restarts.
func programsCheck(cgroup string, p *pinFolders) sensor.Check {
	msg := "the sensor's programs see every process in " + cgroup
	if p == nil {
		msg += "; they are not pinned, so they end with zoyyad"
	} else {
		msg += "; they are pinned in " + p.maps() + ", so they stay attached while zoyyad restarts"
	}
	return sensor.Check{Name: sensor.ProgramsCheckName, Status: sensor.OK, Message: msg}
}

// retireCheck is the doctor line of the removal of older pins after a
// start: an error leaves older programs attached beside the new ones. They
// record, and deny only by a fail map this build writes only as fail-open,
// so that costs time on each connect, nothing more.
func retireCheck(removed []string, err error) sensor.Check {
	const name = "older programs"
	if err != nil {
		return sensor.Check{Name: name, Message: "older programs of Zoyya stay attached beside the new ones: " + err.Error(),
			Fix: "restart zoyyad; it removes them again"}
	}
	msg := "no older programs of Zoyya were attached"
	if len(removed) > 0 {
		msg = fmt.Sprintf("the older programs of Zoyya were detached (%d folder(s) of pins removed)", len(removed))
	}
	return sensor.Check{Name: name, Status: sensor.OK, Message: msg}
}
