//go:build !unix

package fetch

import (
	"errors"

	"github.com/sgnd/zoyya/internal/trust"
)

// folderOf: the owner of a folder is not read on this system yet, so no
// file place is trusted; a URL place works.
func folderOf(string) (trust.Folder, error) {
	return trust.Folder{}, errors.New("a policy file is not read on this system yet")
}
