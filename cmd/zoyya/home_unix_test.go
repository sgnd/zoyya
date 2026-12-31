//go:build unix

package main

import (
	"os"
	"testing"
)

// The home folder is used only when it belongs to the account that runs
// zoyya: a sudo that keeps HOME must not leave root's files in it.
func TestPersonHomeIsTheCallersOwn(t *testing.T) {
	own := t.TempDir()
	t.Setenv("HOME", own)
	if dir, err := personHome(); err != nil || dir != own {
		t.Errorf("own folder: %q, %v", dir, err)
	}
	t.Setenv("HOME", own+"/missing")
	if _, err := personHome(); err == nil {
		t.Error("a folder that is not there was taken")
	}
	if os.Geteuid() == 0 {
		t.Skip("root owns the folder the last case needs another account to own")
	}
	t.Setenv("HOME", "/")
	if _, err := personHome(); err == nil {
		t.Error("the folder of another account was taken")
	}
}
