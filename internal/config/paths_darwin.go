package config

// DefaultPaths are the folders of the config store on macOS.
func DefaultPaths() (Paths, error) {
	return Paths{Dir: "/etc/zoyya", State: "/var/db/zoyya"}, nil
}
