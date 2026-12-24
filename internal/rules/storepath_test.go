package rules

import (
	"strings"
	"testing"
)

const (
	hashA = "0c0fn0vn4hd2n0xm8qr9ilsx0yw0j6bn"
	hashB = "9q2xya5k1rjc7sdgvhm3np0lwfz8b4ia"
)

// A rule on a versioned store path with a matching hash pin matches the
// same program of another version, and never a different program.
func TestMatchStorePathIgnoresVersion(t *testing.T) {
	nix := "/nix/store/" + hashA + "-curl-8.5.0/bin/curl"
	brew := "/opt/homebrew/Cellar/curl/8.5.0/bin/curl"
	cases := []struct {
		name string
		rule string
		path string
		want bool
	}{
		// the same program after an upgrade
		{"nix new version and hash", nix, "/nix/store/" + hashB + "-curl-8.6.0/bin/curl", true},
		{"nix same path", nix, nix, true},
		{"nix older version", nix, "/nix/store/" + hashB + "-curl-7.88.1/bin/curl", true},
		{"nix name with a dash", "/nix/store/" + hashA + "-python3-minimal-3.11.6/bin/python3", "/nix/store/" + hashB + "-python3-minimal-3.12.1/bin/python3", true},
		{"brew new version", brew, "/opt/homebrew/Cellar/curl/8.6.0_1/bin/curl", true},
		{"brew intel prefix", "/usr/local/Cellar/curl/8.5.0/bin/curl", "/usr/local/Cellar/curl/8.6.0/bin/curl", true},
		{"linuxbrew prefix", "/home/linuxbrew/.linuxbrew/Cellar/curl/8.5.0/bin/curl", "/home/linuxbrew/.linuxbrew/Cellar/curl/8.6.0/bin/curl", true},

		// a different program
		{"nix name prefix trick", nix, "/nix/store/" + hashB + "-curl-evil-8.5.0/bin/curl", false},
		{"nix shorter name", "/nix/store/" + hashA + "-curl-evil-8.5.0/bin/curl", "/nix/store/" + hashB + "-curl-8.5.0/bin/curl", false},
		{"nix text after the version", nix, "/nix/store/" + hashB + "-curl-8.5.0-evil/bin/curl", false},
		{"nix dev output", nix, "/nix/store/" + hashB + "-curl-8.6.0-dev/bin/curl", false},
		{"nix man output", nix, "/nix/store/" + hashB + "-curl-8.6.0-man/bin/curl", false},
		{"nix bin output across versions", "/nix/store/" + hashA + "-curl-8.5.0-bin/bin/curl", "/nix/store/" + hashB + "-curl-8.6.0-bin/bin/curl", true},
		{"nix dashed version", "/nix/store/" + hashA + "-foo-unstable-2024-01-02/bin/foo", "/nix/store/" + hashB + "-foo-unstable-2025-03-04/bin/foo", true},
		{"nix other file", nix, "/nix/store/" + hashB + "-curl-8.6.0/bin/curl-config", false},
		{"nix dot dot", nix, "/nix/store/" + hashB + "-curl-8.6.0/../" + hashB + "-evil-1.0/bin/curl", false},
		{"nix dot dot inside", nix, "/nix/store/" + hashB + "-curl-8.6.0/bin/../bin/curl", false},
		{"nix empty component", nix, "/nix/store/" + hashB + "-curl-8.6.0//bin/curl", false},
		{"nix hash too short", nix, "/nix/store/abc-curl-8.6.0/bin/curl", false},
		{"nix hash bad letter", nix, "/nix/store/" + "e" + hashB[1:] + "-curl-8.6.0/bin/curl", false},
		{"nix no version", nix, "/nix/store/" + hashB + "-curl/bin/curl", false},
		{"nix hash in rule cannot widen", "/nix/store/" + hashA + "-curl-8.5.0/bin/curl", "/nix/store/" + hashA + "-wget-8.5.0/bin/curl", false},
		{"nix not under store", nix, "/tmp/nix/store/" + hashB + "-curl-8.6.0/bin/curl", false},
		{"brew other formula", brew, "/opt/homebrew/Cellar/curl-evil/8.5.0/bin/curl", false},
		{"brew other prefix", brew, "/usr/local/Cellar/curl/8.5.0/bin/curl", false},
		{"brew dot dot version", brew, "/opt/homebrew/Cellar/curl/../bin/curl", false},
		{"brew dot dot inside", brew, "/opt/homebrew/Cellar/curl/8.6.0/../../evil/1.0/bin/curl", false},
		{"brew other file", brew, "/opt/homebrew/Cellar/curl/8.6.0/bin/curl2", false},
		{"brew nix mix", brew, "/nix/store/" + hashB + "-curl-8.5.0/bin/curl", false},
		{"plain path keeps exact", "/usr/lib/curl/8.5.0/bin/curl", "/usr/lib/curl/8.6.0/bin/curl", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcherFor(t, ruleDoc("program = \""+tc.rule+"\"\nidentity = \"sha256:"+strings.Repeat("ab", 32)+"\"\naction = \"deny\""))
			c := baseConn()
			c.Program.Path = tc.path
			if d := m.Match(Query{}, c); d.Matched != tc.want {
				t.Fatalf("Matched = %v, want %v (decision %+v)", d.Matched, tc.want, d)
			}
		})
	}
}

// The identity pin decides across versions: the package's signer or hash
// matches, another does not, and a rule without a pin keeps its exact path.
func TestMatchStorePathNeedsThePin(t *testing.T) {
	nix := "/nix/store/" + hashA + "-curl-8.5.0/bin/curl"
	brew := "/opt/homebrew/Cellar/curl/8.5.0/bin/curl"
	nixNew := "/nix/store/" + hashB + "-curl-8.6.0/bin/curl"
	brewNew := "/opt/homebrew/Cellar/curl/8.6.0/bin/curl"
	hashAB := "\nidentity = \"sha256:" + strings.Repeat("ab", 32) + "\""
	hashCD := "\nidentity = \"sha256:" + strings.Repeat("cd", 32) + "\""
	signer := "\nidentity = \"signer:Example Corp (ABCDE12345)\""
	cases := []struct {
		name, rule, path string
		change           func(*Program)
		want             bool
	}{
		{"nix path only, other version", "program = \"" + nix + "\"", nixNew, nil, false},
		{"nix path only, same path", "program = \"" + nix + "\"", nix, nil, true},
		{"brew path only, other version", "program = \"" + brew + "\"", brewNew, nil, false},
		{"nix hash matches", "program = \"" + nix + "\"" + hashAB, nixNew, nil, true},
		{"nix hash differs", "program = \"" + nix + "\"" + hashCD, nixNew, nil, false},
		{"nix hash not known", "program = \"" + nix + "\"" + hashAB, nixNew, func(p *Program) { p.Hash = "" }, false},
		{"brew signer matches", "program = \"" + brew + "\"" + signer, brewNew, nil, true},
		{"brew signer differs", "program = \"" + brew + "\"\nidentity = \"signer:Someone Else\"", brewNew, nil, false},
		{"brew unsigned", "program = \"" + brew + "\"" + signer, brewNew, func(p *Program) { p.Signature = SignatureNone }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcherFor(t, ruleDoc(tc.rule+"\naction = \"allow\""))
			c := baseConn()
			c.Program.Path = tc.path
			if tc.change != nil {
				tc.change(&c.Program)
			}
			if d := m.Match(Query{}, c); d.Matched != tc.want {
				t.Fatalf("Matched = %v, want %v (decision %+v)", d.Matched, tc.want, d)
			}
		})
	}
}
