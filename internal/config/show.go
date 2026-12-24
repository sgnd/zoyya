package config

// ShowData is the answer of `config show`: every setting with its value in
// force, and what the store made of each file.
type ShowData struct {
	Generation uint64        `json:"generation"`
	Settings   []SettingData `json:"settings"`
	Files      []FileState   `json:"files"`
}

// SettingData is one setting in `config show`.
type SettingData struct {
	Key string `json:"key"`
	// Value is text, or a list of names for dns.except.
	Value any `json:"value"`
	// Set is true when a file sets the key; false means the default.
	Set bool `json:"set"`
	// Locked is true when the managed policy sets the key.
	Locked bool `json:"locked,omitempty"`
	// NotInForce is true when the value is stored and this release does not
	// apply it: a key or a mode that is Coming soon.
	NotInForce bool `json:"not_in_force,omitempty"`
}

// Show returns the answer of `config show` for this snapshot. mode comes
// first, from rules.toml; the other keys follow in the order of Keys.
func (s *Snapshot) Show() ShowData {
	d := ShowData{Generation: s.gen, Files: s.Files()}
	// A managed mode does not lock mode: the stricter of the two is in force,
	// so a person can still tighten it.
	// The mode the files name; when it is not built, silent-allow is in
	// force, as `status` says.
	d.Settings = append(d.Settings, SettingData{
		Key: "mode", Value: string(s.Mode()), Set: s.local.Mode != "" || s.managed.Mode != "",
		NotInForce: ModeRelease(s.Mode()) != "",
	})
	for _, k := range keys {
		v, _ := s.settings.Get(k.Name)
		sd := SettingData{Key: k.Name, Set: s.settings.IsSet(k.Name), Locked: s.settings.Locked(k.Name),
			NotInForce: !KeyInForce(k.Name)}
		if k.Kind == KindList {
			list := v.List
			if list == nil {
				list = []string{}
			}
			sd.Value = list
		} else {
			sd.Value = v.Text
		}
		d.Settings = append(d.Settings, sd)
	}
	return d
}

// NotInForce returns the settings the files set that this release does not
// apply, in the order of `config show`: the mode when it is not built, then
// the keys. A default is not named: no file asked for it.
func (s *Snapshot) NotInForce() []string {
	var names []string
	for _, sd := range s.Show().Settings {
		if sd.Set && sd.NotInForce {
			names = append(names, sd.Key)
		}
	}
	return names
}
