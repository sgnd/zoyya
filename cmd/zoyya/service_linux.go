package main

import (
	"os"

	"github.com/sgnd/zoyya/internal/service"
)

// serviceManager runs zoyyad's service under systemd. An install from an
// archive takes zoyyad from the folder of this zoyya. Uninstall also
// removes the nft table of the queue.
func serviceManager() *service.Manager {
	self, err := os.Executable()
	if err != nil {
		self = ""
	}
	return &service.Manager{Sys: service.Exec{}, Self: self,
		RemoveTable: func() (bool, error) { return service.RemoveQueueTable(0) }}
}
