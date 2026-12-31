package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/caller"
)

// runSkill runs an agent skill command as an AI agent, with home as the home
// folder, and returns the exit code, the envelope and its data.
func runSkill(t *testing.T, home string, args ...string) (int, envelope, skillData) {
	t.Helper()
	var o, e bytes.Buffer
	code := Run(append([]string{"agent", "skill"}, args...), Env{Stdout: &o, Stderr: &e, Version: "9.9.9",
		Caller: func() caller.Caller { return caller.Caller{Kind: caller.Agent} },
		Home:   func() (string, error) { return home, nil }})
	env := decode(t, o.String())
	var d skillData
	if len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &d); err != nil {
			t.Fatal(err)
		}
	}
	return code, env, d
}

func claudeSkill(home string) string {
	return filepath.Join(home, ".claude", "skills", "zoyya", "SKILL.md")
}

func agentsSkill(home string) string {
	return filepath.Join(home, ".agents", "skills", "zoyya", "SKILL.md")
}

func skillActions(d skillData) string {
	var as []string
	for _, f := range d.Files {
		as = append(as, f.Action)
	}
	return strings.Join(as, ",")
}

// marked is text with the line that marks a file of zoyya, written out here
// by hand: files of an older zoyya must stay readable.
func marked(text string) string {
	return fmt.Sprintf("%s\n<!-- Written by zoyya agent skill install. SHA-256 of the text above: %x -->\n", text, sha256.Sum256([]byte(text)))
}

func repoSkill(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../skills/zoyya/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func wantFile(t *testing.T, path, text string) {
	t.Helper()
	if b, err := os.ReadFile(path); err != nil || string(b) != text {
		t.Errorf("%s: err %v, holds %.80q, want %.80q", path, err, b, text)
	}
}

// tree lists every file and folder below dir, in slash form.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	got := []string{}
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if rel, _ := filepath.Rel(dir, path); err == nil && rel != "." {
			got = append(got, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Skipf("this system makes no link here: %v", err)
	}
}

// The skill of the repository lands in both folders, every path is named,
// nothing else is left, and a second run changes nothing. An agent may do it.
func TestSkillInstallWritesTheSkill(t *testing.T) {
	home := t.TempDir()
	code, e, d := runSkill(t, home, "install")
	if code != 0 || !e.OK || skillActions(d) != "created,created" || d.DryRun {
		t.Fatalf("exit %d, %+v, %+v", code, e.Error, d)
	}
	if d.Files[0].Path != claudeSkill(home) || d.Files[1].Path != agentsSkill(home) {
		t.Errorf("paths = %+v", d.Files)
	}
	wantFile(t, claudeSkill(home), marked(repoSkill(t)))
	wantFile(t, agentsSkill(home), marked(repoSkill(t)))
	want := []string{".agents", ".agents/skills", ".agents/skills/zoyya", ".agents/skills/zoyya/SKILL.md",
		".claude", ".claude/skills", ".claude/skills/zoyya", ".claude/skills/zoyya/SKILL.md"}
	if got := tree(t, home); !slices.Equal(got, want) {
		t.Errorf("home holds %v", got)
	}
	named := []string{}
	for _, p := range d.Folders {
		rel, _ := filepath.Rel(home, p)
		named = append(named, filepath.ToSlash(rel))
	}
	if !slices.Equal(named, []string{".claude", ".claude/skills", ".claude/skills/zoyya", ".agents", ".agents/skills", ".agents/skills/zoyya"}) {
		t.Errorf("folders named = %v", named)
	}
	if code, _, d := runSkill(t, home, "install"); code != 0 || skillActions(d) != "unchanged,unchanged" || len(d.Folders) != 0 {
		t.Errorf("second run: exit %d, %+v", code, d)
	}
}

// A named agent gets its own folder only; an unknown one is refused.
func TestSkillInstallForOneAgent(t *testing.T) {
	for agent, path := range map[string]func(string) string{"claude": claudeSkill, "codex": agentsSkill, "cursor": agentsSkill, "gemini": agentsSkill} {
		home := t.TempDir()
		code, _, d := runSkill(t, home, "install", agent)
		if code != 0 || len(d.Files) != 1 || d.Files[0].Path != path(home) || len(tree(t, home)) != 4 {
			t.Errorf("%s: exit %d, %+v, home %v", agent, code, d, tree(t, home))
		}
	}
	home := t.TempDir()
	for _, verb := range []string{"install", "uninstall"} {
		if code, e, _ := runSkill(t, home, verb, "nobody"); code != 2 || e.Error == nil || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Hint, "claude, codex, cursor or gemini") {
			t.Errorf("%s nobody: exit %d, %+v", verb, code, e.Error)
		}
	}
	if got := tree(t, home); len(got) != 0 {
		t.Errorf("an unknown agent left %v", got)
	}
}

// A dry run names the same files and folders and touches nothing.
func TestSkillDryRunsChangeNothing(t *testing.T) {
	home := t.TempDir()
	code, _, plan := runSkill(t, home, "install", "--dry-run")
	if code != 0 || !plan.DryRun || skillActions(plan) != "created,created" {
		t.Errorf("install: exit %d, %+v", code, plan)
	}
	if got := tree(t, home); len(got) != 0 {
		t.Fatalf("the dry run made %v", got)
	}
	_, _, did := runSkill(t, home, "install")
	if !slices.Equal(plan.Folders, did.Folders) {
		t.Errorf("the dry run names %v, the run made %v", plan.Folders, did.Folders)
	}
	before := tree(t, home)
	code, _, plan = runSkill(t, home, "uninstall", "--dry-run")
	if code != 0 || !plan.DryRun || skillActions(plan) != "removed,removed" || !slices.Equal(tree(t, home), before) {
		t.Errorf("uninstall: exit %d, %+v, home %v", code, plan, tree(t, home))
	}
	if _, _, did = runSkill(t, home, "uninstall"); !slices.Equal(plan.Folders, did.Folders) || len(did.Folders) != 2 {
		t.Errorf("the dry run names %v, the run removed %v", plan.Folders, did.Folders)
	}
}

// The file of another zoyya version, which nobody changed, is replaced.
func TestSkillInstallUpdatesItsOwnFile(t *testing.T) {
	home := t.TempDir()
	put(t, claudeSkill(home), marked("an older skill\n"))
	if code, _, d := runSkill(t, home, "install", "claude", "--dry-run"); code != 0 || skillActions(d) != "updated" {
		t.Errorf("dry run: exit %d, %+v", code, d)
	}
	wantFile(t, claudeSkill(home), marked("an older skill\n"))
	if code, _, d := runSkill(t, home, "install", "claude"); code != 0 || skillActions(d) != "updated" {
		t.Errorf("exit %d, %+v", code, d)
	}
	wantFile(t, claudeSkill(home), marked(repoSkill(t)))
	if got := tree(t, home); len(got) != 4 {
		t.Errorf("the update left more than the skill: %v", got)
	}
}

// foreign are files zoyya did not write, or that were changed since.
func foreign(t *testing.T) map[string]string {
	return map[string]string{
		"a person's own":       "my own notes\n",
		"empty":                "",
		"a copy made by hand":  repoSkill(t),
		"edited":               strings.Replace(marked(repoSkill(t)), "# zoyya", "# my zoyya", 1),
		"text after the mark":  marked(repoSkill(t)) + "my note\n",
		"larger than any mark": marked(strings.Repeat("a", maxSkillBytes)),
	}
}

// A file that is not as zoyya wrote it stops the install before anything is
// written, in the other folder too, and an uninstall leaves it.
func TestSkillCommandsLeaveOtherFilesAlone(t *testing.T) {
	for name, text := range foreign(t) {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			put(t, agentsSkill(home), text)
			before := tree(t, home)
			for _, args := range [][]string{{"install"}, {"install", "codex"}, {"install", "--dry-run"}} {
				code, e, _ := runSkill(t, home, args...)
				if code != 8 || e.Error == nil || e.Error.Code != "SKILL_EXISTS" || !strings.Contains(e.Error.Message, agentsSkill(home)) {
					t.Errorf("%v: exit %d, %+v", args, code, e.Error)
				}
			}
			code, _, d := runSkill(t, home, "uninstall")
			if code != 0 || skillActions(d) != "absent,kept" || d.Files[1].Why == "" || len(d.Folders) != 0 {
				t.Errorf("uninstall: exit %d, %+v", code, d)
			}
			wantFile(t, agentsSkill(home), text)
			if got := tree(t, home); !slices.Equal(got, before) {
				t.Errorf("home holds %v, want %v", got, before)
			}
		})
	}
}

// No link is followed: neither one on the way to the skill, also one that
// stays inside the home folder, nor one in the place of the file. What is
// behind it stays as it was, a skill of zoyya's own included.
func TestSkillCommandsFollowNoLink(t *testing.T) {
	for _, tt := range []struct {
		name, at, target string // both below the home folder
		code             string
	}{
		{"the agent's folder", ".claude", "dotfiles", "SKILL_FAILED"},
		{"the skills folder", ".claude/skills", "dotfiles/skills", "SKILL_FAILED"},
		{"the folder of the skill", ".claude/skills/zoyya", "dotfiles/skills/zoyya", "SKILL_FAILED"},
		{"the file", ".claude/skills/zoyya/SKILL.md", "dotfiles/skills/zoyya/SKILL.md", "SKILL_EXISTS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			behind := filepath.Join(home, "dotfiles", "skills", "zoyya", "SKILL.md")
			put(t, behind, marked("an older skill\n"))
			link(t, filepath.Join(home, filepath.FromSlash(tt.target)), filepath.Join(home, filepath.FromSlash(tt.at)))
			before := tree(t, home)
			if code, e, _ := runSkill(t, home, "install"); code == 0 || e.Error == nil || e.Error.Code != tt.code {
				t.Errorf("install: exit %d, %+v, want %s", code, e.Error, tt.code)
			}
			if code, _, d := runSkill(t, home, "uninstall"); code != 0 || skillActions(d) != "kept,absent" {
				t.Errorf("uninstall: exit %d, %+v", code, d)
			}
			wantFile(t, behind, marked("an older skill\n"))
			if got := tree(t, home); !slices.Equal(got, before) {
				t.Errorf("home holds %v, want %v", got, before)
			}
			// The other folder is no link, so its agents can have the skill.
			if code, _, d := runSkill(t, home, "install", "codex"); code != 0 || skillActions(d) != "created" {
				t.Errorf("install codex: exit %d, %+v", code, d)
			}
		})
	}
}

// Uninstall removes the skill, also one of an older zoyya, and its folder;
// the folders above and what others put there stay.
func TestSkillUninstallRemovesOnlyItsOwn(t *testing.T) {
	home := t.TempDir()
	runSkill(t, home, "install")
	put(t, claudeSkill(home), marked("an older skill\n"))
	other := filepath.Join(home, ".claude", "skills", "other", "SKILL.md")
	put(t, other, "another skill\n")
	note := filepath.Join(filepath.Dir(agentsSkill(home)), "note.md")
	put(t, note, "a note\n")
	code, _, d := runSkill(t, home, "uninstall")
	if code != 0 || skillActions(d) != "removed,removed" || !slices.Equal(d.Folders, []string{filepath.Dir(claudeSkill(home))}) {
		t.Errorf("exit %d, %+v", code, d)
	}
	want := []string{".agents", ".agents/skills", ".agents/skills/zoyya", ".agents/skills/zoyya/note.md",
		".claude", ".claude/skills", ".claude/skills/other", ".claude/skills/other/SKILL.md"}
	if got := tree(t, home); !slices.Equal(got, want) {
		t.Errorf("home holds %v, want %v", got, want)
	}
	if code, _, d := runSkill(t, home, "uninstall"); code != 0 || skillActions(d) != "absent,absent" {
		t.Errorf("second run: exit %d, %+v", code, d)
	}
}

// Without a home folder of the caller nothing is written.
func TestSkillCommandsNeedAHome(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, home := range map[string]func() (string, error){
		"none":           nil,
		"refused":        func() (string, error) { return "/home/ana", errors.New("it belongs to another account") },
		"not a full one": func() (string, error) { return "home", nil },
	} {
		for _, verb := range []string{"install", "uninstall"} {
			var o, e bytes.Buffer
			code := Run([]string{"agent", "skill", verb}, Env{Stdout: &o, Stderr: &e, Home: home})
			if env := decode(t, o.String()); code != 5 || env.Error == nil || env.Error.Code != "SKILL_FAILED" {
				t.Errorf("%s, %s: exit %d, %+v", name, verb, code, env.Error)
			}
		}
	}
	if got := tree(t, "."); len(got) != 0 {
		t.Errorf("left %v", got)
	}
}

// At a terminal each path has a line of its own.
func TestSkillTextNamesEveryPath(t *testing.T) {
	home := t.TempDir()
	text := func(args ...string) string {
		var o, e bytes.Buffer
		if code := Run(append([]string{"agent", "skill"}, args...), Env{Stdout: &o, Stderr: &e, StdoutIsTerminal: true,
			Home: func() (string, error) { return home, nil }}); code != 0 {
			t.Fatalf("%v: exit %d, %s", args, code, e.String())
		}
		return o.String()
	}
	folder := filepath.Dir(claudeSkill(home))
	for _, tt := range []struct {
		args []string
		want []string
	}{
		{[]string{"install", "claude", "--dry-run"}, []string{"would be made " + folder + "\n", "would be created " + claudeSkill(home) + " (claude)\n"}},
		{[]string{"install", "claude"}, []string{"made " + folder + "\n", "created " + claudeSkill(home) + " (claude)\n", "restart your AI agent"}},
		{[]string{"uninstall", "--dry-run"}, []string{"would be removed " + claudeSkill(home) + " (claude)\n", "would be removed " + folder + "\n", "not there: " + agentsSkill(home) + "\n"}},
		{[]string{"uninstall"}, []string{"removed " + claudeSkill(home) + " (claude)\n", "removed " + folder + "\n"}},
	} {
		got := text(tt.args...)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%v: %q lacks %q", tt.args, got, w)
			}
		}
	}
}

// The skill fits the open skill format (agentskills.io/specification), so
// the tools that install skills from a repository take it: the folder has
// the name of the skill, and the header holds a name and a description
// within the format's limits.
func TestSkillFitsTheOpenFormat(t *testing.T) {
	_, rest, ok := strings.Cut(repoSkill(t), "---\n")
	head, body, closed := strings.Cut(rest, "\n---\n")
	if !ok || !closed || !strings.HasPrefix(repoSkill(t), "---\n") {
		t.Fatal("the skill does not start with a header between two lines ---")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			t.Fatalf("header line %q is not KEY: VALUE", line)
		}
		fields[k] = v
	}
	if len(fields) != 2 {
		t.Errorf("the header holds %v, want name and description only", fields)
	}
	if name := fields["name"]; name != "zoyya" || len(name) > 64 || !regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString(name) {
		t.Errorf("name %q must be the name of its folder, zoyya", name)
	}
	// In quotes, because the text may hold a colon and a space.
	text, err := strconv.Unquote(fields["description"])
	if n := len([]rune(text)); err != nil || n == 0 || n > 1024 {
		t.Errorf("the description has %d characters (%v), want 1 to 1024 in double quotes", n, err)
	}
	if n := strings.Count(body, "\n"); n > 500 {
		t.Errorf("the skill has %d lines, the format advises at most 500", n)
	}
}
