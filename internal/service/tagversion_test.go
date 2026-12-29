package service

import (
	"os/exec"
	"testing"
)

// packaging/tag-version.sh maps a release tag to the package version the
// release workflow builds: a release candidate gets "~rcN", which dpkg and
// rpm order before the release, and is marked a prerelease. Anything else
// is refused, so a stray tag builds nothing.
func TestTagVersionMapsReleaseAndCandidateTags(t *testing.T) {
	good := map[string]string{
		"v0.5.0":       "0.5.0\nrelease\n",
		"v10.20.30":    "10.20.30\nrelease\n",
		"v0.5.0-rc.1":  "0.5.0~rc1\nprerelease\n",
		"v1.0.0-rc.12": "1.0.0~rc12\nprerelease\n",
	}
	for tag, want := range good {
		out, err := exec.Command("bash", "../../packaging/tag-version.sh", tag).Output()
		if err != nil || string(out) != want {
			t.Errorf("%s: %q, %v; want %q", tag, out, err, want)
		}
	}
	for _, tag := range []string{"v0.5", "0.5.0", "v05.0.0", "v0.5.0-rc.0", "v0.5.0-rc.01", "v0.5.0-rc1", "v0.5.0-beta.1", "v0.5.0-rc.1;x", "v0.5.0\n", ""} {
		err := exec.Command("bash", "../../packaging/tag-version.sh", tag).Run()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
			t.Errorf("%q: %v, want exit 2", tag, err)
		}
	}
}
