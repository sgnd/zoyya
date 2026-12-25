package rules

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// NewID is a fresh id for a rule of set: "r-" and 16 hex digits from the
// system's secure random source. It is not the id of a rule in set. The 64
// random bits keep an id from coming back after its rule is removed: no
// list of old ids is kept, and the chance that one returns is about one in
// 10^19 for each id issued.
func NewID(set Set) (string, error) {
	for range 8 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		id := "r-" + hex.EncodeToString(b[:])
		if !set.hasID(id) {
			return id, nil
		}
	}
	return "", errors.New("rules: no free rule id")
}

func (s Set) hasID(id string) bool {
	for i := range s.Rules {
		if s.Rules[i].ID == id {
			return true
		}
	}
	return false
}
