package service

import (
	"errors"
	"fmt"
	"slices"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// RemoveQueueTable deletes the nft table QueueTable from the network
// namespace netns (a file descriptor; 0 is this process's own); false when
// it was not there.
func RemoveQueueTable(netns int) (bool, error) {
	var opts []nftables.ConnOption
	if netns != 0 {
		opts = append(opts, nftables.WithNetNSFd(netns))
	}
	c, err := nftables.New(opts...)
	if err != nil {
		return false, fmt.Errorf("opening nftables: %w", err)
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("listing the nft tables: %w", err)
	}
	if !slices.ContainsFunc(tables, func(t *nftables.Table) bool { return t.Name == QueueTable }) {
		return false, nil
	}
	c.DelTable(&nftables.Table{Name: QueueTable, Family: nftables.TableFamilyINet})
	err = c.Flush()
	if errors.Is(err, unix.ENOENT) { // removed meanwhile
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("removing the nft table inet %s: %w", QueueTable, err)
	}
	return true, nil
}
