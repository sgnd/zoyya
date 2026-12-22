//go:build !unix

package service

import "errors"

// readArchive: an install from an archive runs on Linux only.
func readArchive(string) (cmd, daemon []byte, err error) {
	return nil, nil, errors.New("an install from an archive runs on Linux only")
}

// checkTargets: an install from an archive runs on Linux only.
func checkTargets(string, []string) error {
	return errors.New("an install from an archive runs on Linux only")
}

// targetError is a folder the install would write into that another account
// could change; none on this system.
type targetError struct{ folder string }

func (e *targetError) Error() string { return e.folder }
