package config

// DefaultPaths are the folders of the config store on Linux.
func DefaultPaths() (Paths, error) {
	return Paths{Dir: "/etc/zoyya", State: "/var/lib/zoyya"}, nil
}
