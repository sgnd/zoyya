package managed

import (
	"errors"
	"maps"
	"slices"

	"github.com/BurntSushi/toml"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// MaxEnrolBytes bounds an enrol file: a place and up to MaxKeys keys.
const MaxEnrolBytes = 64 << 10

// enrolWord is the key that names an enrol file and its format number.
const enrolWord = "zoyya-enrol"

const (
	hintEnrol      = "use the enrol file the admin gave you, unchanged"
	hintPrivateKey = "this is a private key; use the .pub file"
)

// Enrol is an enrol file: where the policy is and the admin keys to pin.
type Enrol struct {
	Place Place
	Keys  []PublicKey
}

// ParseEnrol reads an enrol file, a TOML file of three keys:
//
//	zoyya-enrol = 1
//	policy = "https://example.com/zoyya/policy"
//	admin-keys = ["zoyya-public-key ...", "zoyya-public-key ..."]
//
// folder is the machine's policy folder, which a path place must be in.
func ParseEnrol(data []byte, folder string) (Enrol, error) {
	if len(data) > MaxEnrolBytes {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file is larger than %d bytes", MaxEnrolBytes)
	}
	if err := rules.CheckShape(data); err != nil {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file: %v", err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file is not TOML")
	}
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if k != enrolWord && k != "policy" && k != "admin-keys" {
			return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file has an unknown key %.40q", k)
		}
	}
	if v, ok := raw[enrolWord].(int64); !ok || v != 1 {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file does not start with %s = 1", enrolWord)
	}
	s, ok := raw["policy"].(string)
	if !ok {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file names no policy place")
	}
	p, err := ParsePlace(s, folder)
	if err != nil {
		return Enrol{}, err
	}
	list, ok := raw["admin-keys"].([]any)
	if !ok {
		return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "the enrol file has no admin-keys list")
	}
	var texts []string
	for _, v := range list {
		t, ok := v.(string)
		if !ok {
			return Enrol{}, out.Errf(out.ManagedInvalid, hintEnrol, "admin-keys holds something that is not a key")
		}
		texts = append(texts, t)
	}
	keys, err := ParseAdminKeys(texts)
	if err != nil {
		return Enrol{}, err
	}
	return Enrol{Place: p, Keys: keys}, nil
}

// ParseAdminKeys reads the admin public keys to pin, MinKeys to MaxKeys of
// them. A private key is refused (MANAGED_INVALID): it never belongs on a
// managed device.
func ParseAdminKeys(texts []string) ([]PublicKey, error) {
	if len(texts) < MinKeys || len(texts) > MaxKeys {
		return nil, out.Errf(out.ManagedInvalid, "give the main and the backup public key at least",
			"a device pins %d to %d admin keys, not %d", MinKeys, MaxKeys, len(texts))
	}
	var keys []PublicKey
	for i, t := range texts {
		k, err := ParsePublicKey(t)
		if errors.Is(err, ErrPrivateKey) {
			return nil, out.Errf(out.ManagedInvalid, hintPrivateKey, "admin key %d is a private key", i+1)
		}
		if err != nil {
			return nil, out.Errf(out.ManagedInvalid, hintEnrol, "admin key %d: %v", i+1, err)
		}
		keys = append(keys, k)
	}
	if f := fingerprints(keys); len(slices.Compact(f)) != len(keys) {
		return nil, out.Errf(out.ManagedInvalid, hintEnrol, "an admin key is given twice")
	}
	return keys, nil
}
