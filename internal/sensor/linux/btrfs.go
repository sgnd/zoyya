package linux

import "github.com/sgnd/zoyya/internal/sensor"

// On btrfs, stat gives a file the device of its subvolume, while the kernel
// records the device of the file system, so the first step of the proof
// never passes there: in this release a program on btrfs shows as not
// proven. btrfsCheck is the doctor line that says so, for the root file
// system and for the programs zoyya saw.
func btrfsCheck(root, program bool) sensor.Check {
	const meaning = ": programs on btrfs show as not proven in this release"
	const fix = "nothing to do now; a later release of zoyya proves programs on btrfs"
	switch {
	case root:
		return sensor.Check{Name: "btrfs", Message: "the root file system is btrfs" + meaning, Fix: fix}
	case program:
		return sensor.Check{Name: "btrfs", Message: "a program zoyya saw runs from btrfs" + meaning, Fix: fix}
	}
	return sensor.Check{Name: "btrfs", OK: true,
		Message: "neither the root file system nor a program zoyya saw so far is on btrfs"}
}
