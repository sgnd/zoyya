package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/caller"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/managed"
)

func writeKey(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// add reads the key files and sends their public texts; a private key is
// refused before anything is sent.
func TestManagementAddReadsTheKeyFiles(t *testing.T) {
	main, _ := managed.NewKey()
	backup, _ := managed.NewKey()
	dir := t.TempDir()
	pubs := writeKey(t, dir, "main.pub", main.Public().String()) + "," + writeKey(t, dir, "backup.pub", backup.Public().String())

	d := okData(api.ManagementData{Action: "add", Managed: true, Admin: "Example IT", Version: 1})
	r := runWith(t, d, false, caller.Person, "service", "management", "add",
		"--policy", "https://example.com/p", "--admin-key", pubs, "--ownership", "personal")
	if r.code != 0 || len(d.reqs) != 1 {
		t.Fatalf("%+v", r)
	}
	var a api.ManagementArgs
	if err := json.Unmarshal(d.reqs[0].Args, &a); err != nil {
		t.Fatal(err)
	}
	if a.Policy != "https://example.com/p" || a.Ownership != "personal" || len(a.AdminKeys) != 2 ||
		a.AdminKeys[0] != main.Public().String() {
		t.Fatalf("args %+v", a)
	}

	d = okData(nil)
	priv := writeKey(t, dir, "main.key", main.Marshal())
	r = runWith(t, d, false, caller.Person, "service", "management", "add",
		"--policy", "https://example.com/p", "--admin-key", priv+","+filepath.Join(dir, "backup.pub"))
	if r.code != 2 || len(d.reqs) != 0 || !strings.Contains(r.stdout, "MANAGED_INVALID") {
		t.Fatalf("a private key: %+v, %d requests", r, len(d.reqs))
	}
	if strings.Contains(r.stdout, main.Marshal()) {
		t.Fatal("the answer repeats the private key")
	}
}

func TestManagementWordsMatchManaged(t *testing.T) {
	if maxEnrolBytes != managed.MaxEnrolBytes || privateKeyWord != managed.PrivateKeyWord || managed.StaleAfter != 7*24*time.Hour {
		t.Fatal("the command line's copy of a managed word or bound is out of date")
	}
}

func TestManagementShowPrintsTheLimit(t *testing.T) {
	d := okData(api.ManagementData{Managed: true, Admin: "Example IT", Version: 3, Rules: 2, Mode: "silent-deny",
		Reported: "nothing", Stopped: "fails open when stopped", Limit: managed.HonestLimit, Release: "This release sends no report."})
	r := runWith(t, d, true, caller.Person, "service", "management", "show")
	if r.code != 0 || !strings.Contains(r.stdout, managed.HonestLimit+"\nThis release sends no report.\n") || !strings.Contains(r.stdout, "Example IT") ||
		!strings.Contains(r.stdout, "2 rules, mode silent-deny") {
		t.Fatalf("%+v", r)
	}
}

func TestManagementShowPrintsTheDeviceKey(t *testing.T) {
	d := okData(api.ManagementData{Managed: true, Admin: "Example IT", Version: 3,
		DeviceKey: "sha256:abc", DeviceKeyPublic: "zoyya-device-pub " + managed.Alg + " AAAA"})
	r := runWith(t, d, true, caller.Person, "service", "management", "show")
	if r.code != 0 || !strings.Contains(r.stdout, "device key  sha256:abc\n") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.stdout, "AAAA") {
		t.Fatal("the text prints the whole public key; it belongs in the JSON")
	}
}
