package managed

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/zoyya/internal/config"
)

func TestEnsureDeviceKey(t *testing.T) {
	dir, owner := stateDir(t), uint32(os.Getuid())

	if _, err := LoadDeviceKey(dir, owner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no key yet: err %v, want not exist", err)
	}
	k, made, err := EnsureDeviceKey(dir, owner)
	if err != nil || !made {
		t.Fatalf("first ensure: made %v, err %v", made, err)
	}
	fi, err := os.Lstat(filepath.Join(dir, DeviceKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("key file %v %v, want a plain file with mode 0600", fi, err)
	}
	again, made, err := EnsureDeviceKey(dir, owner)
	if err != nil || made {
		t.Fatalf("second ensure: made %v, err %v; the key must be kept", made, err)
	}
	if again.Public().Fingerprint() != k.Public().Fingerprint() {
		t.Fatal("the second ensure made a new key")
	}
	read, err := LoadDeviceKey(dir, owner)
	if err != nil || read.Public().String() != k.Public().String() {
		t.Fatalf("load: %v", err)
	}

	t.Run("the public text names the device, the algorithm and the key", func(t *testing.T) {
		f := strings.Fields(k.Public().String())
		if len(f) != 3 || f[0] != DevicePublicWord || f[1] != Alg {
			t.Fatalf("public text %.80q", k.Public().String())
		}
		if strings.Contains(k.Public().String(), secretText(t, dir)) {
			t.Fatal("the public text holds the private key")
		}
	})
	t.Run("a device key file is not an admin key", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(dir, DeviceKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePublicKey(string(b)); err == nil {
			t.Fatal("a device key file was read as an admin public key")
		}
		if _, err := ParsePublicKey(k.Public().String()); err == nil {
			t.Fatal("a device public key was read as an admin public key")
		}
	})
	t.Run("a key file other accounts can read is refused", func(t *testing.T) {
		p := filepath.Join(dir, DeviceKeyFile)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(p, 0o600)
		if _, err := LoadDeviceKey(dir, owner); !errors.Is(err, config.ErrUntrusted) {
			t.Fatalf("err %v", err)
		}
		if _, _, err := EnsureDeviceKey(dir, owner); !errors.Is(err, config.ErrUntrusted) {
			t.Fatalf("ensure err %v; a refused file must not be replaced", err)
		}
	})
	t.Run("a damaged key file is refused without its text in the error", func(t *testing.T) {
		bad := stateDir(t)
		secret := strings.Repeat("Q", 40)
		if err := config.WritePrivate(bad, DeviceKeyFile, []byte(secret+" "+Alg+" AAAA"), owner); err != nil {
			t.Fatal(err)
		}
		_, err := LoadDeviceKey(bad, owner)
		if err == nil {
			t.Fatal("a damaged key was read")
		}
		if strings.Contains(err.Error(), "QQQQ") {
			t.Fatalf("the error holds the file's text: %v", err)
		}
		if _, _, err := EnsureDeviceKey(bad, owner); err == nil {
			t.Fatal("ensure replaced a damaged key; it must refuse")
		}
	})
}

// secretText is the base64 field of the key file in dir.
func secretText(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, DeviceKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b))
	if len(f) != 3 || f[0] != DeviceKeyWord {
		t.Fatalf("key file has %d fields", len(f))
	}
	return f[2]
}
