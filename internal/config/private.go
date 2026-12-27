package config

import (
	"fmt"
	"os"
)

// ReadPrivate reads dir/name, a state file only root (or the store's owner)
// may read: the folders pass the trust check of the config store, the file
// is not a link, belongs to root or owner, and no other account can read or
// write it. A missing file gives an error matching os.ErrNotExist.
func ReadPrivate(dir, name string, max int64, owner uint32) ([]byte, error) {
	d, err := resolveDir(dir)
	if err != nil {
		return nil, err
	}
	r, _ := readTrusted(d, d, name, max, owner, true)
	switch {
	case r.err != nil:
		return nil, r.err
	case r.absent:
		return nil, fmt.Errorf("%s: %w", name, os.ErrNotExist)
	}
	return r.data, nil
}

// WritePrivate replaces dir/name with data in one step, mode 0600, after the
// folders pass the trust check. The folder must exist.
func WritePrivate(dir, name string, data []byte, owner uint32) error {
	d, err := resolveDir(dir)
	if err != nil {
		return err
	}
	return writeFile(d, d, name, data, 0o600, owner, nil)
}
