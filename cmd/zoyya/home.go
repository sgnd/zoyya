package main

import "os"

// personHome is the home folder of the person who runs zoyya, or an error
// when HOME names a folder of another account.
func personHome() (string, error) {
	dir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return dir, checkOwner(dir)
}
