package linux

import "github.com/sgnd/zoyya/internal/sensor"

// On btrfs, stat gives a file the device of its subvolume, while the kernel
// records the device of the file system, so the first step of the proof
// never passes there: in this release a program on btrfs shows as not
// proven. btrfsCheck is the doctor line that says so, for the root file
// system and for the programs zoyya saw. Proving programs on btrfs is a
// part that comes later, so the line is not installed, not a fault: a
// btrfs machine is not unhealthy for it.
func btrfsCheck(root, program bool) sensor.Check {
	const meaning = ": programs on btrfs show as not proven; a later release of zoyya proves them"
	switch {
	case root:
		return sensor.Check{Name: "btrfs", Status: sensor.NotInstalled, Message: "the root file system is btrfs" + meaning}
	case program:
		return sensor.Check{Name: "btrfs", Status: sensor.NotInstalled, Message: "a program zoyya saw runs from btrfs" + meaning}
	}
	return sensor.Check{Name: "btrfs", Status: sensor.OK,
		Message: "neither the root file system nor a program zoyya saw so far is on btrfs"}
}
