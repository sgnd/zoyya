// Package skills holds the agent skill that ships inside the zoyya binary.
package skills

import _ "embed"

// Zoyya is skills/zoyya/SKILL.md. `zoyya agent skill install` writes it.
//
//go:embed zoyya/SKILL.md
var Zoyya string
