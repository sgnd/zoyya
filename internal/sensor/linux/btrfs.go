package linux

import "github.com/sgnd/zoyya/internal/sensor"

// On btrfs, stat gives a file the device of its subvolume, so the programs
// record that device there too, from btrfs's own types (the inode's root
// and its anon_dev). They find those types in the kernel's BTF, or in the
// btrfs module's where btrfs is a module. A kernel that describes them
// not leaves the programs with the file system's device, which stat never
// shows, so no program on btrfs is proven there.
//
// btrfsCheck is the doctor line of it: root tells whether the root file
// system is btrfs, program whether a program zoyya saw runs from btrfs,
// described whether the kernel describes btrfs's types to the programs.
func btrfsCheck(root, program, described bool) sensor.Check {
	const name = "btrfs"
	var where string
	switch {
	case root:
		where = "the root file system is btrfs"
	case program:
		where = "a program Zoyya saw runs from btrfs"
	default:
		return sensor.Check{Name: name, Status: sensor.OK,
			Message: "neither the root file system nor a program Zoyya saw so far is on btrfs"}
	}
	if described {
		return sensor.Check{Name: name, Status: sensor.OK,
			Message: where + ": programs on btrfs are proven with the device of their subvolume"}
	}
	return sensor.Check{Name: name, Message: where + ", and the kernel does not describe btrfs's types to the sensor: programs on btrfs show as not proven",
		Fix: "use a kernel with BTF for btrfs (built in, or a module with CONFIG_DEBUG_INFO_BTF_MODULES), then restart zoyyad"}
}
