package service

import (
	"os/exec"
	"strings"
	"testing"
)

// packaging/tag-version.sh maps a release tag to the package version the
// release workflow builds: a release candidate gets "~rcN", which dpkg and
// rpm order before the release, and is marked a prerelease. Anything else
// is refused, so a stray tag builds nothing. The file-name version has no
// "~", and verify-walk.sh derives the same one from the package version.
func TestTagVersionMapsReleaseAndCandidateTags(t *testing.T) {
	good := map[string]string{
		"v0.5.0":       "0.5.0\nrelease\n0.5.0\n",
		"v10.20.30":    "10.20.30\nrelease\n10.20.30\n",
		"v0.5.0-rc.1":  "0.5.0~rc1\nprerelease\n0.5.0-rc.1\n",
		"v1.0.0-rc.12": "1.0.0~rc12\nprerelease\n1.0.0-rc.12\n",
	}
	for tag, want := range good {
		out, err := exec.Command("bash", "../../packaging/tag-version.sh", tag).Output()
		if err != nil || string(out) != want {
			t.Errorf("%s: %q, %v; want %q", tag, out, err, want)
			continue
		}
		lines := strings.Split(string(out), "\n")
		walk, err := exec.Command("bash", "-c", `version=$1; echo "${version/\~rc/-rc.}"`, "_", lines[0]).Output()
		if err != nil || strings.TrimSpace(string(walk)) != lines[2] {
			t.Errorf("%s: verify-walk.sh's file form %q, want %q", tag, walk, lines[2])
		}
	}
	for _, tag := range []string{"v0.5", "0.5.0", "v05.0.0", "v0.5.0-rc.0", "v0.5.0-rc.01", "v0.5.0-rc1", "v0.5.0-beta.1", "v0.5.0-rc.1;x", "v0.5.0\n", ""} {
		err := exec.Command("bash", "../../packaging/tag-version.sh", tag).Run()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
			t.Errorf("%q: %v, want exit 2", tag, err)
		}
	}
}

// packaging/image-latest.sh decides whether a published release's container
// image becomes latest: a release candidate, and a patch of an older minor,
// never do, and a tag that is not published is refused.
func TestImageLatestMovesOnlyForTheNewestPublishedRelease(t *testing.T) {
	run := func(tag, published string) (string, int) {
		cmd := exec.Command("bash", "../../packaging/image-latest.sh", tag)
		cmd.Stdin = strings.NewReader(published)
		out, err := cmd.Output()
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	for _, c := range []struct {
		tag, published, want string
		code                 int
	}{
		{"v0.5.0", "v0.5.0\nv0.5.0-rc.1\nv0.4.3\n", "yes\n", 0},
		{"v0.10.0", "v0.9.9\nv0.10.0\n", "yes\n", 0},
		{"v0.4.4", "v0.4.4\nv0.5.0\nv0.4.3\n", "no\n", 0},
		{"v0.4.4", "v0.4.4\nv0.5.0-rc.1\nv0.4.3\n", "yes\n", 0}, // v0.5.0 is not published yet
		{"v0.5.0-rc.1", "v0.5.0-rc.1\nv0.4.3\n", "no\n", 0},
		{"v0.5.0-rc.1", "v0.5.0-rc.1\n", "no\n", 0},
		{"v0.5.0", "v0.4.3\n", "", 2}, // still a draft
		{"v0.5.0", "", "", 2},
		{"v0.5", "v0.5\n", "", 2},
		{"", "v0.4.3\n", "", 2},
	} {
		if got, code := run(c.tag, c.published); got != c.want || code != c.code {
			t.Errorf("%q of %q: %q, exit %d; want %q, exit %d", c.tag, c.published, got, code, c.want, c.code)
		}
	}
}
