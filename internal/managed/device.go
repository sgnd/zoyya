package managed

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/sgnd/zoyya/internal/config"
)

// DeviceKeyFile is the device key in zoyya's state folder: root-owned, mode
// 0600. The key is made on the device, signs only what this device says
// about itself, and never leaves the device.
const DeviceKeyFile = "device.key"

// The first word of the device key file, and of its public text. Neither is
// an admin key word, so neither can be pinned as an admin key.
const (
	DeviceKeyWord    = "zoyya-device-key"
	DevicePublicWord = "zoyya-device-pub"
)

// maxDeviceKeyBytes bounds the key file: the word, Alg and the seeds in
// base64, with room to spare.
const maxDeviceKeyBytes = 1 << 10

// errDeviceKeyDamaged is the refusal of a key file that does not read. It
// carries no text of the file, which holds a secret.
var errDeviceKeyDamaged = errors.New(DeviceKeyFile + ": the device key does not read")

// DeviceKey is the signing key of this device. It has no String method and
// no exported field, so it never lands in a message or a log.
type DeviceKey struct {
	k *PrivateKey
}

// DevicePublic is the public half of a device key.
type DevicePublic struct {
	PublicKey
}

// Public is the public half of d.
func (d *DeviceKey) Public() DevicePublic { return DevicePublic{d.k.Public()} }

// String is the public text: its word, Alg and the key in base64.
func (p DevicePublic) String() string {
	return DevicePublicWord + " " + Alg + " " + base64.StdEncoding.EncodeToString(p.raw)
}

// LoadDeviceKey reads dir/DeviceKeyFile after the trust check of dir and the
// file. A missing file gives an error matching os.ErrNotExist.
func LoadDeviceKey(dir string, owner uint32) (*DeviceKey, error) {
	b, err := config.ReadPrivate(dir, DeviceKeyFile, maxDeviceKeyBytes, owner)
	if err != nil {
		return nil, err
	}
	seed, err := keyField(string(b), DeviceKeyWord)
	if err != nil {
		return nil, errDeviceKeyDamaged
	}
	k, err := privateFromSeed(seed)
	if err != nil {
		return nil, errDeviceKeyDamaged
	}
	return &DeviceKey{k: k}, nil
}

// EnsureDeviceKey reads the device key, or makes and writes one when there
// is none; made says which. A key file that does not read, or fails the
// trust check, is refused and left as it is: replacing it would change the
// device's identity behind the admin's back. The caller runs it from one
// goroutine at a time.
func EnsureDeviceKey(dir string, owner uint32) (d *DeviceKey, made bool, err error) {
	d, err = LoadDeviceKey(dir, owner)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return d, false, err
	}
	k, err := NewKey()
	if err != nil {
		return nil, false, fmt.Errorf("making the device key: %w", err)
	}
	text := DeviceKeyWord + " " + Alg + " " + base64.StdEncoding.EncodeToString(k.seed) + "\n"
	if err := config.WritePrivate(dir, DeviceKeyFile, []byte(text), owner); err != nil {
		return nil, false, fmt.Errorf("writing the device key: %w", err)
	}
	return &DeviceKey{k: k}, true, nil
}
