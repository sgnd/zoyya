//go:build !unix

package service

import "errors"

// readArchive: an install from an archive runs on Linux only.
func readArchive(string) (cmd, daemon []byte, err error) {
	return nil, nil, errors.New("an install from an archive runs on Linux only")
}
