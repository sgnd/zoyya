//go:build !linux

package service

// RemoveQueueTable: no nft table outside Linux.
func RemoveQueueTable(int) (bool, error) { return false, nil }
