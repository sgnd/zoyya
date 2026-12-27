package managed

import (
	"context"
	"errors"
	"os"

	"github.com/sgnd/zoyya/internal/config"
)

// Source is the managed tier of the config store: the policy held in the
// managed state of Dir. A device with no state is not managed and has an
// empty tier. A state that cannot be read is an error, and the store keeps
// the tier in force: management never fails open because a file broke.
type Source struct {
	Dir   string // zoyya's state folder
	Owner uint32 // the account besides root that may own it; zoyyad: 0
}

// Managed implements config.ManagedSource.
func (s Source) Managed(context.Context) (config.Managed, error) {
	d, err := Load(s.Dir, s.Owner)
	if errors.Is(err, os.ErrNotExist) {
		return config.Managed{}, nil
	}
	if err != nil {
		return config.Managed{}, err
	}
	return d.Managed(), nil
}

var _ config.ManagedSource = Source{}
