package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/skills"
)

// skillPlace is a folder below the person's home that AI agents read skills
// from, and the agents that read it.
type skillPlace struct {
	folder []string
	agents []string
}

var skillPlaces = []skillPlace{
	{[]string{".claude", "skills"}, []string{"claude"}},
	{[]string{".agents", "skills"}, []string{"codex", "cursor", "gemini"}},
}

const (
	skillFolder = "zoyya" // the open skill format wants the name of the skill
	skillName   = "SKILL.md"
	// maxSkillBytes bounds the read of a file that is there already; a
	// larger one is not zoyya's.
	maxSkillBytes = 1 << 20

	// The last line of a skill file zoyya wrote: the hash of the text above
	// it. It tells a file nobody changed since from one a person wrote or
	// edited. It is no protection: whoever can write the file can write the
	// line too.
	markStart = "<!-- Written by zoyya agent skill install. SHA-256 of the text above: "
	markEnd   = " -->\n"
)

// markedSkill is text as zoyya writes it: with the line that marks it.
func markedSkill(text string) string {
	sum := sha256.Sum256([]byte(text))
	return text + "\n" + markStart + hex.EncodeToString(sum[:]) + markEnd
}

// wroteSkill reports whether zoyya, of this version or another, wrote data
// and nobody changed it since.
func wroteSkill(data string) bool {
	i := strings.LastIndex(data, "\n"+markStart)
	return i >= 0 && markedSkill(data[:i]) == data
}

// skillFile is one skill file: what happened to it, or would on a dry run.
type skillFile struct {
	Path   string   `json:"path"`
	Agents []string `json:"agents"`
	Action string   `json:"action"` // created, updated, unchanged; removed, absent, kept
	Why    string   `json:"why,omitempty"`
}

// skillData is the answer of both skill commands. Folders are the ones an
// install made or an uninstall removed.
type skillData struct {
	Files   []skillFile `json:"files"`
	Folders []string    `json:"folders"`
	DryRun  bool        `json:"dry_run"`
}

// notAFolder is the error for a name on the way to the skill that is a link
// or a file: zoyya goes through folders only.
type notAFolder struct{ path string }

func (e notAFolder) Error() string {
	return e.path + " is a link or a file, and zoyya goes through real folders only"
}

// openFolders opens the folders of parts below home, one by one, each held
// open while the next is looked at, so no link is followed on the way. With
// create it makes a missing one; without, it returns a nil root. missing
// lists the folders that were not there. Home itself may be a link: whoever
// set up the account chose it.
func openFolders(home string, parts []string, create bool) (at *os.Root, missing []string, err error) {
	at, err = os.OpenRoot(home)
	if err != nil {
		return nil, nil, err
	}
	path := home
	for i, part := range parts {
		path = filepath.Join(path, part)
		next, made, err := openNext(at, part, path, create)
		_ = at.Close()
		if made {
			missing = append(missing, path)
		}
		if !create && errors.Is(err, fs.ErrNotExist) {
			for _, p := range parts[i+1:] {
				missing = append(missing, path)
				path = filepath.Join(path, p)
			}
			return nil, append(missing, path), nil
		}
		if err != nil {
			return nil, missing, err
		}
		at = next
	}
	return at, missing, nil
}

// openNext opens the folder name in at; path is its full path. made says
// that this call made it.
func openNext(at *os.Root, name, path string, create bool) (next *os.Root, made bool, err error) {
	// Lstat first: os.Root follows a link that stays inside the folder.
	li, err := at.Lstat(name)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := at.Mkdir(name, 0o755); err != nil {
			return nil, false, err
		}
		made = true
		li, err = at.Lstat(name)
	}
	if err != nil {
		return nil, made, err
	}
	if !li.IsDir() {
		return nil, made, notAFolder{path}
	}
	next, err = at.OpenRoot(name)
	if err != nil {
		return nil, made, err
	}
	fi, err := next.Stat(".")
	if err != nil || !os.SameFile(li, fi) {
		_ = next.Close()
		return nil, made, errors.Join(err, notAFolder{path})
	}
	return next, made, nil
}

// readSkill reads the skill file in dir. there is false when no file has the
// name; ours is false for a file zoyya did not write or one changed since,
// and for a link, which is not read.
func readSkill(dir *os.Root) (text string, there, ours bool, err error) {
	li, err := dir.Lstat(skillName)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, false, err
	}
	if !li.Mode().IsRegular() || li.Size() > maxSkillBytes {
		return "", true, false, nil
	}
	f, err := dir.Open(skillName)
	if err != nil {
		return "", true, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", true, false, err
	}
	if !os.SameFile(li, fi) {
		return "", true, false, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSkillBytes+1))
	if err != nil {
		return "", true, false, err
	}
	return string(b), true, wroteSkill(string(b)), nil
}

// writeNew writes text to the file name in dir, which must be new. A file it
// could not finish is removed.
func writeNew(dir *os.Root, name, text string) error {
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = dir.Remove(name)
	}
	return err
}

// replaceSkill puts text in the place of the skill file in dir, whole or not
// at all, through a new file beside it.
func replaceSkill(dir *os.Root, text string) error {
	tmp := "." + skillName + "." + rand.Text()
	if err := writeNew(dir, tmp, text); err != nil {
		return err
	}
	if err := dir.Rename(tmp, skillName); err != nil {
		_ = dir.Remove(tmp)
		return err
	}
	return nil
}

// skillAsk is what both skill commands read first: the places they are
// about, the person's home and whether it is a dry run.
func (c call) skillAsk() (places []skillPlace, home string, dry bool, oe *out.Error) {
	names, oe := c.names(0, 1, "one agent at most")
	if oe != nil {
		return nil, "", false, oe
	}
	places = skillPlaces
	if len(names) == 1 {
		places = nil
		for _, p := range skillPlaces {
			if slices.Contains(p.agents, names[0]) {
				places = []skillPlace{p}
			}
		}
		if places == nil {
			return nil, "", false, out.Usage("%s knows no such agent", c.leaf.Command()).
				WithHint("name claude, codex, cursor or gemini, or leave the name out for all of them")
		}
	}
	err := errors.New("it is not known")
	if c.env.Home != nil {
		home, err = c.env.Home()
	}
	if err == nil && !filepath.IsAbs(home) {
		err = errors.New("it is not a full path")
	}
	if err != nil {
		return nil, "", false, out.Errf(out.SkillFailed, "run it as yourself, without sudo, with HOME set to your own home folder",
			"your home folder cannot be used: %s", plain(err.Error()))
	}
	return places, filepath.Clean(home), c.in.flags["dry-run"] == "true", nil
}

// skillPath is the skill file of a place.
func skillPath(home string, p skillPlace) string {
	return filepath.Join(home, filepath.Join(p.folder...), skillFolder, skillName)
}

// skillFailed is the error of a folder or file at path that could not be
// used.
func skillFailed(path string, err error) *out.Error {
	var nf notAFolder
	if errors.As(err, &nf) {
		return out.Errf(out.SkillFailed,
			"name an agent whose folder is no link, or copy skills/zoyya/SKILL.md of the Zoyya repository there yourself", "%s", plain(nf.Error()))
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err // its path is relative to an open folder
	}
	return out.Errf(out.SkillFailed, "check that you may read and write this folder", "%s: %s", plain(path), plain(err.Error()))
}

// runSkillInstall writes the skill for the agents asked for. It looks at
// every place before it writes to one, so a file that is not zoyya's in one
// of them leaves all of them as they were.
func runSkillInstall(c call) (Result, *out.Error) {
	places, home, dry, oe := c.skillAsk()
	if oe != nil {
		return Result{}, oe
	}
	want := markedSkill(skills.Zoyya)
	d := skillData{Files: []skillFile{}, Folders: []string{}, DryRun: dry}
	for _, p := range places {
		f, missing, oe := planSkill(home, p, want)
		if oe != nil {
			return Result{}, oe
		}
		d.Files = append(d.Files, f)
		if dry {
			d.Folders = append(d.Folders, missing...)
		}
	}
	if dry {
		return Result{Data: d, Text: installSkillText(d)}, nil
	}
	plan := d.Files
	d.Files = []skillFile{}
	for i, p := range places {
		if plan[i].Action != "unchanged" {
			made, err := writeSkill(home, p, want, plan[i].Action)
			d.Folders = append(d.Folders, made...)
			if err != nil {
				// What was written before the fault is still the answer.
				return Result{Data: d, Text: installSkillText(d)}, skillFailed(plan[i].Path, err)
			}
		}
		d.Files = append(d.Files, plan[i])
	}
	return Result{Data: d, Text: installSkillText(d)}, nil
}

// planSkill says what an install does at a place, and which folders it
// makes. It changes nothing.
func planSkill(home string, p skillPlace, want string) (skillFile, []string, *out.Error) {
	f := skillFile{Path: skillPath(home, p), Agents: p.agents, Action: "created"}
	dir, missing, err := openFolders(home, append(slices.Clone(p.folder), skillFolder), false)
	if err != nil {
		return f, nil, skillFailed(f.Path, err)
	}
	if dir == nil {
		return f, missing, nil
	}
	defer dir.Close()
	text, there, ours, err := readSkill(dir)
	switch {
	case err != nil:
		return f, nil, skillFailed(f.Path, err)
	case !there:
	case !ours:
		return f, nil, out.Errf(out.SkillExists,
			"nothing was written; move that file away and run it again, or name one agent that reads another folder",
			"%s is not as zoyya wrote it: another program or a person wrote or changed it", plain(f.Path))
	case text == want:
		f.Action = "unchanged"
	default:
		f.Action = "updated"
	}
	return f, nil, nil
}

// writeSkill does what planSkill said and returns the folders it made. It
// looks again at a file it replaces.
func writeSkill(home string, p skillPlace, want, action string) (made []string, err error) {
	dir, made, err := openFolders(home, append(slices.Clone(p.folder), skillFolder), true)
	if err != nil {
		return made, err
	}
	defer dir.Close()
	if action == "created" {
		return made, writeNew(dir, skillName, want)
	}
	_, _, ours, err := readSkill(dir)
	if err == nil && !ours {
		err = errors.New("the file changed while zoyya looked at it; it was left as it is")
	}
	if err != nil {
		return made, err
	}
	return made, replaceSkill(dir, want)
}

func installSkillText(d skillData) string {
	would, changed := "", false
	if d.DryRun {
		would = "would be "
	}
	var b strings.Builder
	for _, p := range d.Folders {
		fmt.Fprintf(&b, "%smade %s\n", would, plain(p))
	}
	for _, f := range d.Files {
		if f.Action == "unchanged" {
			fmt.Fprintf(&b, "unchanged %s\n", plain(f.Path))
			continue
		}
		changed = true
		fmt.Fprintf(&b, "%s%s %s (%s)\n", would, f.Action, plain(f.Path), strings.Join(f.Agents, ", "))
	}
	if changed && !d.DryRun {
		b.WriteString("restart your AI agent so it sees the skill\n")
	}
	return b.String()
}

// runSkillUninstall removes the skill files zoyya wrote and nobody changed
// since, and their folder when nothing else is in it. Any other file, and
// whatever is behind a link, stays and is named.
func runSkillUninstall(c call) (Result, *out.Error) {
	places, home, dry, oe := c.skillAsk()
	if oe != nil {
		return Result{}, oe
	}
	d := skillData{Files: []skillFile{}, Folders: []string{}, DryRun: dry}
	for _, p := range places {
		f, folder, err := removeSkill(home, p, dry)
		if err != nil {
			return Result{Data: d, Text: uninstallSkillText(d)}, skillFailed(f.Path, err)
		}
		d.Files = append(d.Files, f)
		if folder {
			d.Folders = append(d.Folders, filepath.Dir(f.Path))
		}
	}
	return Result{Data: d, Text: uninstallSkillText(d)}, nil
}

// removeSkill removes the skill file of a place when it is zoyya's. folder
// says that its folder went too, or would on a dry run.
func removeSkill(home string, p skillPlace, dry bool) (f skillFile, folder bool, err error) {
	f = skillFile{Path: skillPath(home, p), Agents: p.agents, Action: "absent"}
	above, _, err := openFolders(home, p.folder, false)
	var dir *os.Root
	if err == nil && above != nil {
		defer above.Close()
		dir, _, err = openNext(above, skillFolder, filepath.Dir(f.Path), false)
	}
	var nf notAFolder
	switch {
	case errors.As(err, &nf):
		// An install writes behind no link, so nothing there is zoyya's.
		f.Action, f.Why = "kept", nf.Error()
		return f, false, nil
	case errors.Is(err, fs.ErrNotExist):
		return f, false, nil
	case err != nil:
		return f, false, err
	case dir == nil:
		return f, false, nil
	}
	// Windows removes no folder that is open, so dir closes before that.
	alone, err := takeSkill(dir, &f, dry)
	_ = dir.Close()
	if err != nil || !alone || dry {
		return f, alone, err
	}
	// Remove takes an empty folder only: a file that came since stays.
	return f, above.Remove(skillFolder) == nil, nil
}

// takeSkill removes the skill file in dir when it is zoyya's, and writes
// into f what it did. alone says that it was the only thing in dir.
func takeSkill(dir *os.Root, f *skillFile, dry bool) (alone bool, err error) {
	_, there, ours, err := readSkill(dir)
	if err != nil || !there {
		return false, err
	}
	if !ours {
		f.Action, f.Why = "kept", "it is not as zoyya wrote it: another program or a person wrote or changed it"
		return false, nil
	}
	list, err := dir.Open(".")
	if err != nil {
		return false, err
	}
	entries, err := list.ReadDir(2)
	_ = list.Close()
	if err != nil {
		return false, err
	}
	if !dry {
		if err := dir.Remove(skillName); err != nil {
			return false, err
		}
	}
	f.Action = "removed"
	return len(entries) == 1, nil
}

func uninstallSkillText(d skillData) string {
	would := ""
	if d.DryRun {
		would = "would be "
	}
	var b strings.Builder
	for _, f := range d.Files {
		switch f.Action {
		case "absent":
			fmt.Fprintf(&b, "not there: %s\n", plain(f.Path))
		case "kept":
			fmt.Fprintf(&b, "kept %s: %s\n", plain(f.Path), plain(f.Why))
		default:
			fmt.Fprintf(&b, "%s%s %s (%s)\n", would, f.Action, plain(f.Path), strings.Join(f.Agents, ", "))
		}
	}
	for _, p := range d.Folders {
		fmt.Fprintf(&b, "%sremoved %s\n", would, plain(p))
	}
	return b.String()
}
