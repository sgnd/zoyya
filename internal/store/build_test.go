package store

import (
	"os"
	"os/exec"
	"testing"
)

// The log must build for every system zoyya ships on, with no C compiler:
// the driver is pure Go.
func TestStoreBuildsForEverySystem(t *testing.T) {
	if testing.Short() {
		t.Skip("cross builds are skipped with -short")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		cmd := exec.Command(gobin, "build", "github.com/sgnd/zoyya/internal/store")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("GOOS=%s: %v\n%s", goos, err, b)
		}
	}
}
